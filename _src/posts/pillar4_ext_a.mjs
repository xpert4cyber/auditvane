export const PILLAR_4_EXT_A = [
  {
    slug: 'add-application-entra-audit-log-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'Add Application Entra Audit Log Forensics',
    title: 'Investigating Add Application Events in Entra ID Directory Audit Logs',
    description: 'Analyze Entra ID Add application audit logs to separate legitimate DevOps app registrations from unauthorized OAuth application creation.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Add application Entra audit log',
    mitreId: 'TA0003 / T1098',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'The Entra ID "Add application" directory audit event records creation of a new App Registration object inside the tenant. Defenders inspect initiatedBy, signInAudience, and requested permissions alongside correlated Service Principal events to verify whether an approved engineering workflow or an unauthorized identity created the cloud application.',
    intro: [
      'Every new App Registration created in Microsoft Entra ID writes an `Add application` record under the `ApplicationManagement` category. Unlike Enterprise Applications added from the gallery, an App Registration defines a tenant-owned identity blueprint capable of receiving credentials and API permissions.',
      'Triaging this event early helps SOC teams catch unapproved cloud apps before they acquire high-privilege roles or broad delegated scopes.'
    ],
    deepDive: [
      'Focus on `signInAudience` to distinguish internal single-tenant apps from multi-tenant configurations that accept external directory tokens. Compare the `initiatedBy` principal against authorized CI/CD service accounts and Application Administrator change records.'
    ],
    scenario: [
      'During routine review, an analyst notices `Add application` for "Payroll-Sync-Helper" submitted by `contractor.dev@contoso-demo.invalid` from `198.51.100.42` outside change hours. Correlating `correlationId` in AuditVane shows an immediate `Add service principal` record, enabling rapid verification and disablement before API permissions were granted.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Directory action executed in Entra ID', 'Add application outside change windows'],
      ['initiatedBy.user / app', 'Actor creating the App Registration', 'Non-engineering user or unfamiliar automation IP'],
      ['targetResources.displayName', 'Name assigned to the new app object', 'Lookalike IT, billing, or PDF utility naming'],
      ['SignInAudience', 'Allowed tenant scope for authentication', 'AzureADMultipleOrgs on an internal-only tool'],
      ['correlationId', 'Links paired directory creation events', 'Rapidly followed by credential or consent updates']
    ],
    comparisonTitle: 'Single-Tenant vs. Multi-Tenant App Registration',
    comparisonHeaders: ['Attribute', 'Internal Line-of-Business App', 'High-Risk Unauthorized App'],
    comparisonRows: [
      ['Creator Identity', 'Approved DevOps pipeline or App Admin', 'Unprivileged user or anomalous session IP'],
      ['Sign-In Audience', 'AzureADMyOrg (single tenant)', 'AzureADMultipleOrgs or personal accounts'],
      ['Governance Record', 'Linked ticket and group ownership', 'No CMDB entry and sole individual owner']
    ],
    jsonTitle: 'Sample Add Application Entra Audit Record',
    jsonSample: '{\n  "id": "dir-audit-1001",\n  "activityDateTime": "2026-12-06T09:14:22Z",\n  "activityDisplayName": "Add application",\n  "category": "ApplicationManagement",\n  "correlationId": "a1000001-0000-4000-8000-000000000001",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "contractor.dev@contoso-demo.invalid", "ipAddress": "198.51.100.42" } },\n  "targetResources": [{ "type": "Application", "displayName": "Payroll-Sync-Helper", "modifiedProperties": [{ "displayName": "SignInAudience", "newValue": "AzureADMultipleOrgs" }] }]\n}',
    jsonWalkthrough: [
      'The `SignInAudience` property set to `AzureADMultipleOrgs` paired with a non-CI IP (`198.51.100.42`) flags this app registration for immediate owner and ticket verification.'
    ],
    commandTitle: 'Read-Only Graph & KQL Check for New App Registrations',
    commandSample: 'AuditLogs\n| where OperationName == "Add application"\n| project TimeGenerated, Result, InitiatedBy, TargetResources, CorrelationId\n\nGet-MgAuditLogDirectoryAudit -Filter "activityDisplayName eq \'Add application\'" -Top 25 | Select-Object ActivityDateTime, Result, CorrelationId',
    commandOutputTitle: 'Sample Query Output',
    commandOutputSample: 'ActivityDateTime     Result  CorrelationId\n----------------     ------  -------------\n2026-12-06T09:14:22Z success a1000001-0000-4000-8000-000000000001',
    triageSteps: [
      'Load Entra Directory Audit JSON into AuditVane and filter for AV-005 `Add application` events.',
      'Validate the initiating user or app IP against approved IT and DevOps automation ranges.',
      'Pivot on `correlationId` to check for subsequent credential, redirect URI, or permission grants.',
      'Confirm business ownership; if unauthorized, disable the service principal and remove the registration.'
    ],
    verificationChecklist: [
      'Unauthorized App Registration and linked Service Principal removed or disabled.',
      'Sign-in logs reviewed for any tokens requested under the new AppId.',
      'Tenant policy reviewed to restrict non-admin users from registering applications.'
    ],
    pitfalls: [
      'Automated developer platforms routinely create staging apps; baseline known pipeline service principals to avoid alert fatigue.'
    ],
    faqs: [
      { q: 'Can standard users trigger Add application by default?', a: 'Yes, unless the tenant disables user app registration under Entra User settings or authorization policy.' },
      { q: 'Does Add application grant mailbox access automatically?', a: 'No; it only creates the app object, so defenders check correlated permission or role grants.' },
      { q: 'Which AuditVane rule surfaces Add application?', a: 'Rule AV-005 monitors application creation alongside OAuth consents and credential additions.' }
    ]
  },
  {
    slug: 'update-application-redirect-uri-hijacking',
    layoutVariant: 'reference',
    seoTitle: 'Update Application Redirect URI Hijacking',
    title: 'Detecting Redirect URI Hijacking in Entra Update Application Logs',
    description: 'Spot unauthorized reply URL changes in Entra ID Update application audit logs to prevent OAuth authorization code interception.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Update application redirect URI Entra',
    mitreId: 'TA0006 / T1528',
    relatedRules: ['AV-005'],
    readTime: '6 min read',
    published: '2026-12-06',
    updated: '2026-12-09',
    directAnswer: 'Redirect URI changes logged under Entra ID "Update application" alter where Microsoft sends OAuth authorization codes or tokens after sign-in. Reviewing oldValue and newValue inside modifiedProperties reveals whether an approved domain migration occurred or an unverified external endpoint was appended to intercept authentication responses.',
    intro: [
      'Entra ID relies on pre-registered Redirect URIs (`ReplyAddresses`) to ensure authorization codes return strictly to trusted application endpoints. Any edit emits an `Update application` event detailing property deltas.',
      'Because existing endpoints keep working when an extra URI is appended, unauthorized reply URL additions often remain invisible to end users unless audited.'
    ],
    deepDive: [
      'Compare `AppAddress` or `ReplyAddress` entries in `oldValue` versus `newValue`, paying close attention to newly added domains, wildcard patterns, or non-HTTPS callbacks outside approved developer environments.'
    ],
    scenario: [
      'At 22:10 UTC, an alert flagged `Update application` on an internal portal app owned by `app.admin@contoso-demo.invalid` from `203.0.113.19`. Diffing `modifiedProperties` revealed a new external callback domain appended alongside the production URL, prompting immediate rollback and session revocation.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Application configuration modification', 'Update application affecting ReplyAddresses'],
      ['modifiedProperties.oldValue', 'Previously approved callback URIs', 'Production HTTPS domain retained alongside edits'],
      ['modifiedProperties.newValue', 'Updated redirect URI list', 'Unrecognized external domain or wildcard URI'],
      ['initiatedBy.user.ipAddress', 'Source IP submitting the change', 'Off-hours external IP outside corporate egress'],
      ['targetResources.id', 'Object ID of modified App Registration', 'High-visibility SSO or Graph-enabled portal app']
    ],
    comparisonTitle: 'Authorized Redirect URI Update vs. Risky Modification',
    comparisonHeaders: ['Factor', 'Approved Release Update', 'Suspicious Callback Change'],
    comparisonRows: [
      ['Target Domain', 'Corporate-owned DNS zone with TLS', 'Newly registered or unrelated external host'],
      ['URI Format', 'Exact path over HTTPS', 'Overly broad wildcard or plaintext HTTP'],
      ['Change Timing', 'Matched to deployment ticket', 'Ad hoc edit from anomalous IP']
    ],
    jsonTitle: 'Sample Update Application Redirect URI Event',
    jsonSample: '{\n  "id": "dir-audit-1002",\n  "activityDateTime": "2026-12-06T22:10:05Z",\n  "activityDisplayName": "Update application",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "app.admin@contoso-demo.invalid", "ipAddress": "203.0.113.19" } },\n  "targetResources": [{ "type": "Application", "displayName": "Contoso-Intranet-SSO", "modifiedProperties": [{ "displayName": "AppAddress", "oldValue": "[https://portal.contoso-demo.invalid/callback]", "newValue": "[https://portal.contoso-demo.invalid/callback, https://auth-check.example.net/cb]" }] }]\n}',
    jsonWalkthrough: [
      'Comparing `oldValue` against `newValue` immediately isolates the unapproved `auth-check.example.net` entry added without removing the legitimate callback.'
    ],
    commandTitle: 'Audit Redirect URI Changes via KQL and Graph',
    commandSample: 'AuditLogs\n| where OperationName == "Update application"\n| mv-expand tr = TargetResources\n| mv-expand mp = tr.modifiedProperties\n| where mp.displayName has_any ("AppAddress", "ReplyAddress")\n| project TimeGenerated, InitiatedBy, App=tr.displayName, Old=mp.oldValue, New=mp.newValue',
    commandOutputTitle: 'Sample Delta Output',
    commandOutputSample: 'TimeGenerated        App                 Old                                         New\n-------------        ---                 ---                                         ---\n2026-12-06T22:10:05Z Contoso-Intranet-SSO https://portal.contoso-demo.invalid/callback ..., https://auth-check.example.net/cb',
    triageSteps: [
      'Filter Entra Audit JSON for `Update application` events modifying `AppAddress` or `ReplyAddress`.',
      'Diff every added URI against approved corporate domains and DNS ownership records.',
      'Check Entra Sign-In logs for the app to detect unexpected token redemptions or foreign IPs.',
      'Revert unauthorized redirect URIs and revoke refresh tokens for affected sessions.'
    ],
    verificationChecklist: [
      'Production Redirect URI list contains only verified HTTPS endpoints.',
      'Application owners reviewed and confirmed no unauthorized ownership edits occurred.',
      'SIEM alerting enabled for external domain additions on critical SSO apps.'
    ],
    pitfalls: [
      'Localhost callback entries are common on developer test apps, so scope high-severity alerts to production and multi-tenant applications.'
    ],
    faqs: [
      { q: 'Why do attackers append instead of replacing a redirect URI?', a: 'Appending keeps the legitimate app working normally while exposing an alternate endpoint.' },
      { q: 'Are wildcard redirect URIs recommended in Entra ID?', a: 'No; Microsoft advises exact HTTPS redirect URIs to minimize interception risk.' },
      { q: 'Does Purview capture redirect URI changes?', a: 'Yes, Entra directory audit events mirror into Microsoft Purview under RecordType 8.' }
    ]
  },
  {
    slug: 'delete-application-defense-evasion-entra',
    layoutVariant: 'hunting',
    seoTitle: 'Delete Application Defense Evasion Hunting',
    title: 'Hunting Delete Application Events for Entra Defense Evasion',
    description: 'Investigate Delete application audit records in Entra ID to detect premature cleanup, disruption, or post-incident evidence removal.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Delete application Entra audit log',
    mitreId: 'TA0005 / T1562',
    relatedRules: ['AV-005', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'Entra ID logs "Delete application" whenever an App Registration moves to the deleted-applications recycle bin, where it persists for 30 days. Correlating deletions with recent sign-ins and permission changes distinguishes routine decommissioning from unauthorized actors erasing short-lived cloud applications after completing activity.',
    intro: [
      'When an application disappears from the Entra portal, responders must distinguish planned retirement from rushed cleanup following suspicious activity. The `Delete application` audit event preserves the actor, timestamp, and object ID even after removal.',
      'Deleted App Registrations remain recoverable inside the 30-day soft-delete window, giving forensic analysts critical metadata preservation time.'
    ],
    deepDive: [
      'Look for tight create-use-delete windows where `Add application`, permission changes, and `Delete application` occur within hours. Also confirm whether the paired Enterprise Application service principal was deleted separately.'
    ],
    scenario: [
      'An SOC analyst reviewing `MailItemsAccessed` finds references to an unknown `AppId` that no longer exists in live inventory. Searching Entra logs in AuditVane locates `Delete application` executed by `svc.cleanup@contoso-demo.invalid` from `192.0.2.88` thirty minutes after export bursts stopped.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Application soft-delete operation', 'Delete application shortly after API bursts'],
      ['targetResources.id', 'Deleted App Registration Object ID', 'Matches AppId seen in earlier sign-in logs'],
      ['initiatedBy', 'Principal initiating deletion', 'Unexpected user or compromised admin account'],
      ['result', 'Success or failure status', 'Success removing active security or sync app'],
      ['Soft-delete window', '30-day recovery state in Entra', 'Metadata still queryable via deletedItems']
    ],
    comparisonTitle: 'Routine App Decommissioning vs. Rapid Cleanup Pattern',
    comparisonHeaders: ['Indicator', 'Planned Retirement', 'Suspicious Removal'],
    comparisonRows: [
      ['App Lifespan', 'Months or years with low trailing usage', 'Hours or days following creation'],
      ['Ticket Trail', 'Approved change request and owner sign-off', 'No ticket or off-hours execution'],
      ['Paired Activity', 'Gradual secret expiry before removal', 'Active API calls right before deletion']
    ],
    jsonTitle: 'Sample Delete Application Directory Audit JSON',
    jsonSample: '{\n  "id": "dir-audit-1003",\n  "activityDateTime": "2026-12-07T03:45:11Z",\n  "activityDisplayName": "Delete application",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "svc.cleanup@contoso-demo.invalid", "ipAddress": "192.0.2.88" } },\n  "targetResources": [{ "type": "Application", "id": "app-obj-1003", "displayName": "Temp-Audit-Helper" }]\n}',
    jsonWalkthrough: [
      'Preserve `targetResources.id` to look up historical `SignInLogs` and `Purview` records tied to the removed application.'
    ],
    commandTitle: 'Inspect Deleted Apps and Deletion Audit Events',
    commandSample: 'AuditLogs\n| where OperationName == "Delete application"\n| project TimeGenerated, InitiatedBy, TargetResources, CorrelationId\n\nGet-MgDirectoryDeletedItemAsApplication | Select-Object DisplayName, AppId, DeletedDateTime',
    commandOutputTitle: 'Sample Soft-Deleted Application Output',
    commandOutputSample: 'DisplayName        AppId                                DeletedDateTime\n-----------        -----                                ---------------\nTemp-Audit-Helper  00001111-aaaa-2222-bbbb-3333cccc4444 2026-12-07T03:45:11Z',
    triageSteps: [
      'Query `Delete application` events and record the exact `AppId` and deletion timestamp.',
      'Check soft-deleted directory items before the 30-day retention window expires.',
      'Correlate backward across `AuditLogs` and `MailItemsAccessed` to scope what the app accessed.',
      'Verify whether the deleting actor acted under legitimate change authorization.'
    ],
    verificationChecklist: [
      'Deleted application metadata preserved inside case evidence.',
      'No orphaned Service Principal or OAuth grant remains active in Entra.',
      'Upstream actor account audited for anomalous sign-ins.'
    ],
    pitfalls: [
      'Permanent purge removes soft-delete recovery metadata immediately, making exported audit logs essential for historical timelines.'
    ],
    faqs: [
      { q: 'How long does a deleted Entra App Registration stay recoverable?', a: 'Up to 30 days in the deleted applications container unless permanently purged.' },
      { q: 'Does deleting an app erase historical audit logs?', a: 'No; Entra directory and Purview audit entries persist for their configured retention period.' },
      { q: 'Should responders restore a suspicious deleted app?', a: 'No; inspect its metadata read-only rather than re-enabling it in production.' }
    ]
  },
  {
    slug: 'add-service-principal-persistence-entra-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'Add Service Principal Persistence Entra Logs',
    title: 'Analyzing Add Service Principal Events for Entra Persistence Risks',
    description: 'Audit Entra ID Add service principal events to distinguish gallery SaaS onboarding from unauthorized multi-tenant app instantiation.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Add service principal Entra logs',
    mitreId: 'TA0003 / T1098',
    relatedRules: ['AV-005'],
    readTime: '7 min read',
    published: '2026-12-07',
    updated: '2026-12-10',
    directAnswer: 'The "Add service principal" audit record fires whenever a local Enterprise Application instance is instantiated inside Entra ID, either from an internal App Registration or an external multi-tenant app. Analysts review publisher verification, home tenant ID, and paired consent or role assignments to verify authorized onboarding.',
    intro: [
      'In Entra ID, an application object defines software globally while a Service Principal represents that app inside a specific tenant. Seeing `Add service principal` marks the exact moment an external or newly registered app enters your directory.',
      'Not every entry indicates compromise—legitimate SaaS trials trigger it too—so context from paired permission grants and publisher metadata determines risk.'
    ],
    deepDive: [
      'Cross-reference `AppId` against known first-party Microsoft IDs and approved SaaS catalogs. Unverified external apps immediately followed by `Consent to application` or `Add app role assignment to service principal` deserve priority review.'
    ],
    scenario: [
      'A Finance analyst clicked a document-sharing link that silently provisioned an external multi-tenant app, generating `Add service principal` from `198.51.100.71` for `finance.user@contoso-demo.invalid`. AuditVane flagged AV-005, linking the new Service Principal to a subsequent delegated consent grant.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Local enterprise app creation', 'Add service principal for unknown AppId'],
      ['AppId', 'Global application identifier', 'Unverified GUID absent from SaaS allowlist'],
      ['AppOwnerOrganizationId', 'Source tenant hosting the app', 'Unexpected external tenant GUID'],
      ['ServicePrincipalType', 'Application vs. ManagedIdentity', 'Application spawned interactively by user'],
      ['correlationId', 'Groups instantiation with consent', 'Paired with OAuth grant within seconds']
    ],
    comparisonTitle: 'First-Party Service Principal vs. External Multi-Tenant App',
    comparisonHeaders: ['Signal', 'Trusted Microsoft / Gallery App', 'Unapproved External App'],
    comparisonRows: [
      ['Publisher Status', 'Verified Microsoft or vetted vendor', 'Unverified publisher metadata'],
      ['Onboarding Source', 'IT-managed Enterprise Apps workflow', 'Ad hoc end-user consent redirect'],
      ['Permission Footprint', 'Documented minimal scopes', 'Broad directory or mailbox permissions']
    ],
    jsonTitle: 'Sample Add Service Principal Audit Payload',
    jsonSample: '{\n  "id": "dir-audit-1004",\n  "activityDateTime": "2026-12-07T14:02:19Z",\n  "activityDisplayName": "Add service principal",\n  "category": "ApplicationManagement",\n  "correlationId": "a1000004-0000-4000-8000-000000000004",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "finance.user@contoso-demo.invalid", "ipAddress": "198.51.100.71" } },\n  "targetResources": [{ "type": "ServicePrincipal", "displayName": "PDF-Cloud-Preview", "modifiedProperties": [{ "displayName": "ServicePrincipal.AppId", "newValue": "4444aaaa-5555-bbbb-6666-cccc7777dddd" }] }]\n}',
    jsonWalkthrough: [
      'Extracting `ServicePrincipal.AppId` lets responders pivot cleanly into `AADServicePrincipalSignInLogs` and `MailItemsAccessed` telemetry.'
    ],
    commandTitle: 'List Newly Added Service Principals via Graph',
    commandSample: 'AuditLogs\n| where OperationName == "Add service principal"\n| project TimeGenerated, InitiatedBy, TargetResources, CorrelationId\n\nGet-MgServicePrincipal -All | Sort-Object CreatedDateTime -Descending | Select-Object -First 15 DisplayName, AppId, AppOwnerOrganizationId, AccountEnabled',
    commandOutputTitle: 'Sample Recent Service Principals',
    commandOutputSample: 'DisplayName        AppId                                AccountEnabled\n-----------        -----                                --------------\nPDF-Cloud-Preview  4444aaaa-5555-bbbb-6666-cccc7777dddd True',
    triageSteps: [
      'Inspect AV-005 alerts for `Add service principal` events across Entra Audit JSON.',
      'Check `AppOwnerOrganizationId` and publisher verification inside Enterprise Applications.',
      'Pivot on `correlationId` to enumerate any delegated or application permissions attached.',
      'Set `AccountEnabled` to `$false` or remove unapproved enterprise apps after owner check.'
    ],
    verificationChecklist: [
      'Unapproved Service Principal disabled or removed from the tenant.',
      'All associated OAuth grants and role assignments cleared.',
      'User consent settings tightened to prevent repeat shadow IT onboarding.'
    ],
    pitfalls: [
      'Microsoft rolls out new first-party service principals automatically; verify `AppOwnerOrganizationId` before disabling unknown platform entries.'
    ],
    faqs: [
      { q: 'Does Add service principal mean an admin approved the app?', a: 'No; end users can instantiate external service principals if user consent is enabled.' },
      { q: 'What is the difference between AppId and ServicePrincipal ObjectId?', a: 'AppId is global across tenants, while ObjectId identifies the local instance in your directory.' },
      { q: 'Is disabling a Service Principal safer than immediate deletion?', a: 'Disabling (`AccountEnabled = false`) stops sign-ins immediately while preserving metadata for investigation.' }
    ]
  },
  {
    slug: 'update-service-principal-tampering-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'Update Service Principal Tampering Forensics',
    title: 'Investigating Update Service Principal Flag Tampering in Entra Logs',
    description: 'Audit Entra Update service principal events for appRoleAssignmentRequired weakening, accountEnabled toggles, and tag changes.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Update service principal Entra audit',
    mitreId: 'TA0005 / T1562',
    relatedRules: ['AV-005', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'The "Update service principal" event tracks security-relevant property changes on Entra Enterprise Applications, including accountEnabled, appRoleAssignmentRequired, and reply URL flags. Examining modifiedProperties catches quiet policy weakening—such as flipping assignment enforcement off, altering identifier URIs, or re-enabling a previously quarantined enterprise service principal outside approved change windows.',
    intro: [
      'Disabling a suspicious or retired Enterprise Application protects a tenant only while its configuration stays locked. Changes to boolean security controls on a Service Principal emit `Update service principal` entries.',
      'SOC teams often overlook these edits because the application name and granted permissions appear unchanged in inventory dashboards.'
    ],
    deepDive: [
      'Prioritize mutations to `AccountEnabled` (false to true), `AppRoleAssignmentRequired` (true to false, allowing any tenant user to access the app), and `PreferredSingleSignOnMode`.'
    ],
    scenario: [
      'A legacy CRM Enterprise App was previously disabled during cleanup. Two weeks later, `Update service principal` flipped `AccountEnabled` from `false` to `true` via `ops.temp@contoso-demo.invalid` at `203.0.113.55`, triggering SOC review before traffic resumed.'
    ],
    fieldTable: [
      ['AccountEnabled', 'Controls whether the app can sign in', 'Changed from false to true on retired app'],
      ['AppRoleAssignmentRequired', 'Restricts app access to assigned users', 'Flipped from true to false silently'],
      ['ServicePrincipalNames', 'Identifier URIs mapped to the app', 'Unexpected URI added or altered'],
      ['modifiedProperties', 'Exact before/after attribute values', 'Security flags loosened outside CAB'],
      ['initiatedBy', 'Account or app making the edit', 'Non-owner or unexpected source IP']
    ],
    comparisonTitle: 'Hardened Service Principal vs. Weakened Configuration',
    comparisonHeaders: ['Flag', 'Hardened Posture', 'Weakened State'],
    comparisonRows: [
      ['AppRoleAssignmentRequired', 'true (explicit group assignment)', 'false (open to all directory users)'],
      ['AccountEnabled', 'false on retired/quarantined apps', 'Re-enabled without change record'],
      ['Audit Visibility', 'Alert on flag flips via Sentinel/AuditVane', 'Silent drift with no review']
    ],
    jsonTitle: 'Sample Update Service Principal Property Flip',
    jsonSample: '{\n  "id": "dir-audit-1005",\n  "activityDateTime": "2026-12-08T16:30:44Z",\n  "activityDisplayName": "Update service principal",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "ops.temp@contoso-demo.invalid", "ipAddress": "203.0.113.55" } },\n  "targetResources": [{ "type": "ServicePrincipal", "displayName": "Legacy-CRM-SSO", "modifiedProperties": [{ "displayName": "AccountEnabled", "oldValue": "[false]", "newValue": "[true]" }] }]\n}',
    jsonWalkthrough: [
      'The `oldValue` to `newValue` transition confirms a previously disabled Enterprise Application was reactivated outside standard approval.'
    ],
    commandTitle: 'Hunt Service Principal Flag Changes in KQL',
    commandSample: 'AuditLogs\n| where OperationName == "Update service principal"\n| mv-expand tr = TargetResources\n| mv-expand mp = tr.modifiedProperties\n| where mp.displayName in ("AccountEnabled", "AppRoleAssignmentRequired")\n| project TimeGenerated, App=tr.displayName, Prop=mp.displayName, Old=mp.oldValue, New=mp.newValue, InitiatedBy',
    commandOutputTitle: 'Sample Flag Change Output',
    commandOutputSample: 'TimeGenerated        App             Prop           Old     New\n-------------        ---             ----           ---     ---\n2026-12-08T16:30:44Z Legacy-CRM-SSO  AccountEnabled [false] [true]',
    triageSteps: [
      'Filter Entra audit logs for `Update service principal` changes to boolean access flags.',
      'Compare `initiatedBy` against the app owner group and approved change records.',
      'Inspect sign-ins following the toggle timestamp for unauthorized user or daemon access.',
      'Restore secure flag values and tighten RBAC rights to prevent repeat edits.'
    ],
    verificationChecklist: [
      'Critical apps enforce `AppRoleAssignmentRequired = true`.',
      'Quarantined apps remain disabled (`AccountEnabled = false`).',
      'Alerting rules track flips on high-value Enterprise Applications.'
    ],
    pitfalls: [
      'First-party Entra service updates occasionally adjust benign metadata tags; filter queries to security-critical properties.'
    ],
    faqs: [
      { q: 'What happens when AppRoleAssignmentRequired changes to false?', a: 'Any user in the tenant can sign in to the app unless blocked by Conditional Access.' },
      { q: 'Does disabling AccountEnabled revoke active access tokens immediately?', a: 'Existing short-lived tokens may persist briefly until expiry, though new token requests are blocked.' },
      { q: 'Who can modify Service Principal flags?', a: 'Global Admins, Cloud App Admins, App Admins, and assigned Service Principal owners.' }
    ]
  },
  {
    slug: 'remove-service-principal-credentials-audit',
    layoutVariant: 'reference',
    seoTitle: 'Remove Service Principal Credentials Audit',
    title: 'Auditing Remove Service Principal Credentials for Cleanup Verification',
    description: 'Track Remove service principal credentials events in Entra ID to verify secret rotation, incident remediation, and unexpected outages.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Remove service principal credentials',
    mitreId: 'TA0005 / T1531',
    relatedRules: ['AV-005'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-11',
    directAnswer: 'Entra ID emits "Remove service principal credentials" when a client secret or X.509 certificate is deleted from an Enterprise Application. During incident response it proves remediation occurred, while outside change windows it signals either an unplanned secret rotation failure or potential administrative tampering affecting production integrations.',
    intro: [
      'Credential hygiene requires verifying not only when secrets are added, but also when they are removed. The `Remove service principal credentials` log captures the exact `KeyIdentifier` revoked from a Service Principal object.',
      'Responders rely on this record as formal closure evidence after removing an unauthorized secret or completing emergency rotation.'
    ],
    deepDive: [
      'Match `KeyIdentifier` from `oldValue` inside `modifiedProperties` against the inventory collected during triage. If no remaining unexpected keys exist, confirm via sign-in logs that rejected requests occur with invalid-secret errors.'
    ],
    scenario: [
      'Following secret rotation on `HR-Payroll-Sync`, the SOC validated `Remove service principal credentials` emitted by `secops.lead@contoso-demo.invalid` from `192.0.2.15`, confirming the legacy `KeyId` was purged while valid production traffic continued.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Credential revocation event', 'Remove service principal credentials'],
      ['KeyDescription', 'Metadata of removed key', 'Shows exact KeyIdentifier and KeyType'],
      ['initiatedBy', 'Admin or automation removing key', 'Matches IR responder or rotation job'],
      ['targetResources.displayName', 'Affected Service Principal', 'Confirm exact production vs. staging object'],
      ['result', 'Completion outcome', 'Verify success before closing ticket']
    ],
    comparisonTitle: 'Planned Remediation Removal vs. Disruptive Deletion',
    comparisonHeaders: ['Context', 'Approved Incident Cleanup', 'Unauthorized Removal'],
    comparisonRows: [
      ['Actor', 'Authorized responder or vault rotator', 'Unexpected user or foreign IP'],
      ['KeyId Match', 'Targets rogue or expired KeyId', 'Deletes active production secret'],
      ['Follow-Up Telemetry', 'Clean sign-ins via new credential', 'Service outages across dependent apps']
    ],
    jsonTitle: 'Sample Remove Service Principal Credentials Record',
    jsonSample: '{\n  "id": "dir-audit-1006",\n  "activityDateTime": "2026-12-08T18:12:03Z",\n  "activityDisplayName": "Remove service principal credentials",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "secops.lead@contoso-demo.invalid", "ipAddress": "192.0.2.15" } },\n  "targetResources": [{ "type": "ServicePrincipal", "displayName": "HR-Payroll-Sync", "modifiedProperties": [{ "displayName": "KeyDescription", "oldValue": "[KeyIdentifier=9999aaaa-0000-4000-8000-000000001006,KeyType=Password]", "newValue": "" }] }]\n}',
    jsonWalkthrough: [
      'The empty `newValue` confirms the targeted `KeyIdentifier` was successfully stripped from the Service Principal.'
    ],
    commandTitle: 'Verify Remaining Credentials After Removal',
    commandSample: 'AuditLogs\n| where OperationName == "Remove service principal credentials"\n| project TimeGenerated, InitiatedBy, TargetResources\n\n(Get-MgServicePrincipal -Filter "displayName eq \'HR-Payroll-Sync\'").PasswordCredentials | Select-Object DisplayName, KeyId, EndDateTime',
    commandOutputTitle: 'Sample Post-Remediation Check',
    commandOutputSample: 'DisplayName       KeyId                                EndDateTime\n-----------       -----                                -----------\nProd-Rotated-2026 1111bbbb-0000-4000-8000-000000002026 2027-06-08T00:00:00Z',
    triageSteps: [
      'Confirm `Remove service principal credentials` recorded `success` with the intended `KeyIdentifier`.',
      'Inspect both the Service Principal and parent App Registration for leftover keys.',
      'Check `AADServicePrincipalSignInLogs` for failed sign-ins tied to the removed key.',
      'Document the event ID inside the incident closure report.'
    ],
    verificationChecklist: [
      'Target KeyId no longer listed in active PasswordCredentials or KeyCredentials.',
      'Legitimate service integrations continue authenticating without disruption.',
      'Audit event archived for compliance evidence.'
    ],
    pitfalls: [
      'Removing a credential on the Service Principal does not automatically remove credentials stored on the parent App Registration object.'
    ],
    faqs: [
      { q: 'Does deleting a secret invalidate already-issued access tokens?', a: 'Short-lived access tokens remain valid until expiration; new token acquisitions fail immediately.' },
      { q: 'Why monitor credential removal if it improves security?', a: 'Unexpected removals can indicate sabotage, misconfigured automation, or premature cleanup.' },
      { q: 'Where are removed certificate thumbprints recorded?', a: 'Inside `modifiedProperties` under `KeyDescription` as `oldValue`.' }
    ]
  },
  {
    slug: 'add-delegated-permission-grant-entra-logs',
    layoutVariant: 'hunting',
    seoTitle: 'Add Delegated Permission Grant Entra Logs',
    title: 'Hunting Add Delegated Permission Grant Events in Entra Audit Logs',
    description: 'Detect risky OAuth2PermissionGrant scopes in Entra ID directory audit logs, including AllPrincipals tenant-wide consent grants and API risks.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Add delegated permission grant Entra',
    mitreId: 'TA0006 / T1528',
    relatedRules: ['AV-005'],
    readTime: '7 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'The "Add delegated permission grant" (or "Add OAuth2PermissionGrant") audit record captures delegated API scopes granted to an enterprise app on behalf of one user or the entire tenant. Reviewing ConsentType and Scope values quickly separates harmless profile reads from broad Mail, Files, or Directory permissions.',
    intro: [
      'Delegated OAuth grants determine exactly which Microsoft Graph or Office APIs an app can call using a signed-in user context. Unlike interactive password logs, grants persist silently until removed.',
      'Hunting these records directly closes visibility gaps when end users consent to unfamiliar multi-tenant apps without notifying IT.'
    ],
    deepDive: [
      'Prioritize `ConsentType = AllPrincipals` (admin consent applying to every user) and scopes combining data access with `offline_access`. Check the initiating account and correlation group to determine whether consent was intentional.'
    ],
    scenario: [
      'An alert surfaced `Add delegated permission grant` with `Scope = Mail.Read Files.Read.All offline_access` and `ConsentType = AllPrincipals` executed by `helpdesk.admin@contoso-demo.invalid` from `198.51.100.94`. Rapid review caught the over-scoped approval and revoked it immediately.'
    ],
    fieldTable: [
      ['DelegatedPermissionGrant.Scope', 'Space-delimited API permissions', 'Includes Mail.*, Files.*, or Directory.* scopes'],
      ['DelegatedPermissionGrant.ConsentType', 'Principal vs. AllPrincipals', 'AllPrincipals exposes entire tenant'],
      ['initiatedBy', 'Consenting user or admin', 'Privileged account approving unknown app'],
      ['targetResources.id', 'Service Principal / Resource ID', 'Identifies target API (e.g., Microsoft Graph)'],
      ['offline_access', 'Enables long-lived refresh tokens', 'Supports ongoing non-interactive access']
    ],
    comparisonTitle: 'Single-User Consent vs. Tenant-Wide Admin Consent',
    comparisonHeaders: ['Dimension', 'Principal (Single User)', 'AllPrincipals (Admin Consent)'],
    comparisonRows: [
      ['Blast Radius', 'One consenting mailbox/drive', 'All users across the entire tenant'],
      ['Approver Role', 'Standard user (if policy permits)', 'Global, Cloud App, or App Administrator'],
      ['Urgency', 'Verify user & scopes promptly', 'Immediate high-priority validation']
    ],
    jsonTitle: 'Sample Add Delegated Permission Grant Payload',
    jsonSample: '{\n  "id": "dir-audit-1007",\n  "activityDateTime": "2026-12-09T11:20:15Z",\n  "activityDisplayName": "Add OAuth2PermissionGrant",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "helpdesk.admin@contoso-demo.invalid", "ipAddress": "198.51.100.94" } },\n  "targetResources": [{ "type": "ServicePrincipal", "displayName": "Microsoft Graph", "modifiedProperties": [{ "displayName": "DelegatedPermissionGrant.ConsentType", "newValue": "AllPrincipals" }, { "displayName": "DelegatedPermissionGrant.Scope", "newValue": "Mail.Read Files.Read.All offline_access" }] }]\n}',
    jsonWalkthrough: [
      'Both `AllPrincipals` and `offline_access` appear inside `modifiedProperties`, signaling tenant-wide persistent data exposure if unapproved.'
    ],
    commandTitle: 'Enumerate High-Risk Delegated Grants via Graph',
    commandSample: 'Get-MgOauth2PermissionGrant -All | Where-Object { $_.ConsentType -eq "AllPrincipals" -or $_.Scope -match "Mail|Files|Directory" } | Select-Object Id, ClientId, ConsentType, Scope',
    commandOutputTitle: 'Sample Grant Audit Output',
    commandOutputSample: 'Id           ClientId                             ConsentType   Scope\n--           --------                             -----------   -----\ngrant-1007   sp-unknown-4411                      AllPrincipals Mail.Read Files.Read.All offline_access',
    triageSteps: [
      'Inspect AV-005 findings for `Add OAuth2PermissionGrant` and related consent records.',
      'Check `ConsentType` (`AllPrincipals` requires tenant-wide impact review).',
      'Correlate `ClientId` against `MailItemsAccessed` and SharePoint download logs.',
      'Revoke unauthorized grants and restrict tenant user consent policies.'
    ],
    verificationChecklist: [
      'Excessive or unauthorized OAuth2PermissionGrant objects deleted.',
      'Impacted API data access reviewed across Microsoft Purview.',
      'Admin consent workflow enforced for sensitive Graph scopes.'
    ],
    pitfalls: [
      'Some Microsoft UI exports show `Add delegated permission grant` while raw Graph payloads display `Add OAuth2PermissionGrant`; match both strings in hunts.'
    ],
    faqs: [
      { q: 'Does changing a user password revoke an existing OAuth2PermissionGrant?', a: 'No; remove the grant object explicitly in Entra ID or via Microsoft Graph.' },
      { q: 'Which Graph scopes deserve priority monitoring?', a: 'Mail, Files, Notes, Directory, RoleManagement, and offline_access combinations.' },
      { q: 'Does AuditVane parse both event name variants?', a: 'Yes, AuditVane flags consent and delegated grant mutations under rule AV-005.' }
    ]
  },
  {
    slug: 'remove-oauth2permissiongrant-remediation-audit',
    layoutVariant: 'walkthrough',
    seoTitle: 'Remove OAuth2PermissionGrant Remediation Audit',
    title: 'Validating Remove OAuth2PermissionGrant Events After OAuth Incidents',
    description: 'Confirm complete OAuth containment by auditing Remove OAuth2PermissionGrant records across Entra ID and Purview directory audit log exports.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Remove OAuth2PermissionGrant audit log',
    mitreId: 'TA0005 / T1528',
    relatedRules: ['AV-005'],
    readTime: '6 min read',
    published: '2026-12-09',
    updated: '2026-12-12',
    directAnswer: 'Entra ID logs "Remove OAuth2PermissionGrant" when an administrator revokes a delegated API permission grant from an Enterprise Application. Reviewing this event confirms exact scope removal during OAuth incident response and detects unintended revocations that may disrupt business integrations or alter tenant consent baselines.',
    intro: [
      'Deleting a user’s session or resetting MFA does not prove an illicit OAuth grant is gone. Responders rely on `Remove OAuth2PermissionGrant` audit records as immutable evidence that delegated permissions were stripped.',
      'Outside an active incident, the same log catches accidental revocations impacting SaaS productivity tools.'
    ],
    deepDive: [
      'Check `oldValue` inside `modifiedProperties` to verify both the revoked `Scope` string and `ConsentType` (`Principal` or `AllPrincipals`). Pair revocation checks with Service Principal status updates to prevent immediate re-consent.'
    ],
    scenario: [
      'During post-incident audit, `secops.engineer@contoso-demo.invalid` from `192.0.2.33` deleted a rogue `Mail.ReadWrite` grant. Verifying `Remove OAuth2PermissionGrant` in AuditVane confirmed the `AllPrincipals` entry disappeared prior to closing the case.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Delegated grant deletion', 'Remove OAuth2PermissionGrant recorded'],
      ['DelegatedPermissionGrant.Scope', 'Scopes revoked from directory', 'Matches all scopes identified in triage'],
      ['DelegatedPermissionGrant.ConsentType', 'User or tenant scope removed', 'AllPrincipals revocation verified'],
      ['initiatedBy', 'Responder executing cleanup', 'Authorized SOC admin account'],
      ['result', 'API execution outcome', 'Must confirm success status']
    ],
    comparisonTitle: 'Grant Removal vs. Service Principal Disablement',
    comparisonHeaders: ['Action', 'Immediate Effect', 'Gap Remaining Alone'],
    comparisonRows: [
      ['Remove OAuth2PermissionGrant', 'Deletes persisted delegated scopes', 'Users might re-consent if app stays active'],
      ['Disable Service Principal', 'Blocks new token issuance immediately', 'Underlying grant persists if re-enabled'],
      ['Combined Containment', 'Both grant and sign-in path removed', 'Audit historical token usage separately']
    ],
    jsonTitle: 'Sample Remove OAuth2PermissionGrant Record',
    jsonSample: '{\n  "id": "dir-audit-1008",\n  "activityDateTime": "2026-12-09T15:48:00Z",\n  "activityDisplayName": "Remove OAuth2PermissionGrant",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "secops.engineer@contoso-demo.invalid", "ipAddress": "192.0.2.33" } },\n  "targetResources": [{ "type": "ServicePrincipal", "displayName": "Unapproved-Mail-Sync", "modifiedProperties": [{ "displayName": "DelegatedPermissionGrant.Scope", "oldValue": "Mail.ReadWrite offline_access", "newValue": "" }] }]\n}',
    jsonWalkthrough: [
      'Confirm `oldValue` reflects every risky scope discovered earlier and `newValue` is cleared.'
    ],
    commandTitle: 'Confirm Grant Removal via KQL & Graph',
    commandSample: 'AuditLogs\n| where OperationName == "Remove OAuth2PermissionGrant"\n| project TimeGenerated, InitiatedBy, TargetResources, Result\n\nGet-MgOauth2PermissionGrant -Filter "clientId eq \'<sp-object-id>\'"',
    commandOutputTitle: 'Sample Clean Check Output',
    commandOutputSample: 'TimeGenerated        Result  Note\n-------------        ------  ----\n2026-12-09T15:48:00Z success 0 remaining grants for clientId',
    triageSteps: [
      'Locate `Remove OAuth2PermissionGrant` for the targeted `ClientId` in Entra logs.',
      'Confirm zero active delegated grants remain via `Get-MgOauth2PermissionGrant`.',
      'Verify no application-only `AppRoleAssignments` remain on the same Service Principal.',
      'Attach the audit record ID to incident closure documentation.'
    ],
    verificationChecklist: [
      'Zero active OAuth2PermissionGrant entries remain for the rogue app.',
      'Service Principal disabled or deleted to block re-consent.',
      'Follow-up sign-in telemetry shows no renewed access.'
    ],
    pitfalls: [
      'Removing a delegated grant does not remove application-only daemon permissions; audit both grant tables separately.'
    ],
    faqs: [
      { q: 'Does revoking an OAuth grant also disable app-only roles?', a: 'No; app-only permissions live in AppRoleAssignments and must be audited separately.' },
      { q: 'How quickly does Entra stop issuing new tokens after grant removal?', a: 'New token requests fail quickly once directory replication completes.' },
      { q: 'Should responders export the grant details before deletion?', a: 'Yes, export scope and principal metadata first for forensic records.' }
    ]
  },
  {
    slug: 'add-app-role-assignment-user-entra-logs',
    layoutVariant: 'playbook',
    seoTitle: 'Add App Role Assignment to User Entra Logs',
    title: 'Investigating Add App Role Assignment Grant to User in Entra Logs',
    description: 'Monitor Add app role assignment grant to user events to audit access assignments to sensitive SaaS, admin, and internal apps.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Add app role assignment grant to user',
    mitreId: 'TA0004 / T1078',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'The "Add app role assignment grant to user" record logs when an individual user receives access to an Enterprise Application or specific application role inside Entra ID. Auditing these events catches unauthorized onboarding to sensitive SSO portals—such as payroll, cloud consoles, or VPN apps—outside standard group governance.',
    intro: [
      'Organizations rely on Enterprise Application assignments to gate SSO access to cloud consoles, finance tools, and administrative dashboards. Whenever someone assigns a user directly to an app role, Entra records `Add app role assignment grant to user`.',
      'Direct user assignments frequently bypass automated group-based access reviews and entitlement expiration policies.'
    ],
    deepDive: [
      'Check `AppRole.Value` alongside the target application name to distinguish basic viewer access from privileged app-specific admin roles. Correlate the assigning actor with ticketing records.'
    ],
    scenario: [
      'A contractor account `ext.ops@contoso-demo.invalid` received an `Admin` app role inside `Cloud-ERP-SSO` via `Add app role assignment grant to user` from `203.0.113.61`. AuditVane flagged the assignment alongside an unusual actor IP for rapid rollback.'
    ],
    fieldTable: [
      ['activityDisplayName', 'User app assignment event', 'Add app role assignment grant to user'],
      ['AppRole.Value', 'Role granted inside target app', 'Elevated role like Admin or FinanceApprover'],
      ['targetResources.displayName', 'Target user or application', 'Sensitive ERP, AWS/Azure SSO, or VPN app'],
      ['initiatedBy', 'Admin granting the role', 'Outside approved IAM workflow'],
      ['Assignment type', 'Direct user vs. group-inherited', 'Direct assignment bypassing access reviews']
    ],
    comparisonTitle: 'Group-Based Assignment vs. Direct User Grant',
    comparisonHeaders: ['Governance Aspect', 'Group-Based SSO Access', 'Direct User Role Grant'],
    comparisonRows: [
      ['Review Coverage', 'Covered by periodic access reviews', 'Often missed in lifecycle sweeps'],
      ['Audit Visibility', 'Tracked via group membership controls', 'Logged per individual assignment event'],
      ['Risk Level', 'Lower when paired with PIM/approvals', 'Higher on high-privilege SaaS apps']
    ],
    jsonTitle: 'Sample Add App Role Assignment Grant to User JSON',
    jsonSample: '{\n  "id": "dir-audit-1009",\n  "activityDateTime": "2026-12-10T08:40:12Z",\n  "activityDisplayName": "Add app role assignment grant to user",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "iam.ops@contoso-demo.invalid", "ipAddress": "203.0.113.61" } },\n  "targetResources": [{ "type": "User", "userPrincipalName": "ext.ops@contoso-demo.invalid" }, { "type": "ServicePrincipal", "displayName": "Cloud-ERP-SSO", "modifiedProperties": [{ "displayName": "AppRole.Value", "newValue": "Admin" }] }]\n}',
    jsonWalkthrough: [
      'Both the recipient (`ext.ops@contoso-demo.invalid`) and elevated `AppRole.Value` (`Admin`) appear directly in `targetResources`.'
    ],
    commandTitle: 'Audit Direct App Role Assignments via KQL',
    commandSample: 'AuditLogs\n| where OperationName == "Add app role assignment grant to user"\n| project TimeGenerated, InitiatedBy, TargetResources, Result\n\nGet-MgUserAppRoleAssignment -UserId "ext.ops@contoso-demo.invalid" | Select-Object ResourceDisplayName, AppRoleId, CreatedDateTime',
    commandOutputTitle: 'Sample User Assignment Output',
    commandOutputSample: 'ResourceDisplayName AppRoleId                            CreatedDateTime\n------------------- ---------                            ---------------\nCloud-ERP-SSO       2222cccc-0000-4000-8000-000000001009 2026-12-10T08:40:12Z',
    triageSteps: [
      'Filter Entra Directory Audit logs for `Add app role assignment grant to user`.',
      'Prioritize assignments targeting cloud consoles, finance apps, or privileged app roles.',
      'Confirm whether the recipient belongs to an approved authorization group.',
      'Revoke unapproved assignments and migrate access to governed security groups.'
    ],
    verificationChecklist: [
      'Unapproved direct user role assignments removed.',
      'Target application sign-in logs checked for sessions since grant time.',
      'Privileged app access aligned with group-based review policies.'
    ],
    pitfalls: [
      'Default app access roles sometimes carry zero-value GUIDs (`00000000-...`); distinguish standard user access from named privileged roles.'
    ],
    faqs: [
      { q: 'Does this event apply to Microsoft Graph daemon permissions?', a: 'No; daemon app-only permissions log under Add app role assignment to service principal.' },
      { q: 'Why prefer group assignments over direct user grants?', a: 'Groups centralize offboarding, approval workflows, and recurring access reviews.' },
      { q: 'Can guest users receive app role assignments?', a: 'Yes, if permitted by tenant collaboration settings and application policies.' }
    ]
  },
  {
    slug: 'add-app-role-assignment-service-principal',
    layoutVariant: 'hunting',
    seoTitle: 'Add App Role Assignment to Service Principal',
    title: 'Detecting Add App Role Assignment to Service Principal in Entra Logs',
    description: 'Catch high-risk daemon application permissions in Entra ID by monitoring Add app role assignment to service principal audit logs.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Add app role assignment to service principal',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '8 min read',
    published: '2026-12-10',
    updated: '2026-12-13',
    directAnswer: 'The "Add app role assignment to service principal" event records tenant-wide Application Permissions granted to a daemon service principal without requiring an interactive user. High-privilege assignments like Mail.ReadWrite, Files.ReadWrite.All, or RoleManagement.ReadWrite.Directory represent top-priority alerts requiring immediate validation against approved automation change tickets.',
    intro: [
      'Unlike delegated permissions tied to a single user’s rights, Application Permissions operate directly as a background identity across the entire tenant. Entra emits `Add app role assignment to service principal` whenever one is granted.',
      'Because these permissions bypass user MFA and continue working silently for automated scripts, strict auditing is essential.'
    ],
    deepDive: [
      'Examine `AppRole.Value` inside `modifiedProperties` and verify the recipient Service Principal against approved automation inventories. Treat directory write, role management, and tenant-wide mail or file grants as critical.'
    ],
    scenario: [
      'An overnight audit review spotted `Add app role assignment to service principal` granting `Mail.ReadWrite` to `Invoice-Export-Worker` initiated by `app.admin@contoso-demo.invalid` from `198.51.100.12`. AuditVane raised AV-005 immediately so responders could verify and remove the unapproved tenant-wide scope.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Daemon app-only role assignment', 'Add app role assignment to service principal'],
      ['AppRole.Value', 'Exact application permission name', 'Mail.*, Files.*, RoleManagement.*, Directory.*'],
      ['ServicePrincipalObjectId', 'Recipient enterprise app ID', 'Verify against approved automation CMDB'],
      ['ResourceDisplayName', 'Target API (e.g., Microsoft Graph)', 'High-impact core M365 control planes'],
      ['initiatedBy', 'Privileged actor granting role', 'Confirm ticket and session legitimacy']
    ],
    comparisonTitle: 'Delegated Consent vs. Application Role Assignment',
    comparisonHeaders: ['Characteristic', 'Delegated OAuth Grant', 'App Role Assignment (Daemon)'],
    comparisonRows: [
      ['User Context', 'Acts on behalf of a user', 'Acts autonomously without a user'],
      ['Tenant Scope', 'Limited to consenting user(s)', 'Tenant-wide across resources'],
      ['Storage Location', 'OAuth2PermissionGrant', 'ServicePrincipal AppRoleAssignments']
    ],
    jsonTitle: 'Sample Add App Role Assignment to Service Principal Event',
    jsonSample: '{\n  "id": "dir-audit-1010",\n  "activityDateTime": "2026-12-10T23:05:40Z",\n  "activityDisplayName": "Add app role assignment to service principal",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "app.admin@contoso-demo.invalid", "ipAddress": "198.51.100.12" } },\n  "targetResources": [{ "type": "ServicePrincipal", "displayName": "Microsoft Graph", "modifiedProperties": [{ "displayName": "AppRole.Value", "newValue": "Mail.ReadWrite" }, { "displayName": "ServicePrincipal.DisplayName", "newValue": "Invoice-Export-Worker" }] }]\n}',
    jsonWalkthrough: [
      'Notice the permission name `Mail.ReadWrite` paired with `Invoice-Export-Worker` inside `modifiedProperties`, confirming app-only tenant-wide mailbox write access.'
    ],
    commandTitle: 'Audit App-Only Role Assignments via Graph',
    commandSample: 'AuditLogs\n| where OperationName == "Add app role assignment to service principal"\n| project TimeGenerated, InitiatedBy, TargetResources, CorrelationId\n\nGet-MgServicePrincipalAppRoleAssignment -ServicePrincipalId "<sp-id>" | Select-Object ResourceDisplayName, AppRoleId, CreatedDateTime',
    commandOutputTitle: 'Sample App-Only Role Output',
    commandOutputSample: 'ResourceDisplayName AppRoleId                            CreatedDateTime\n------------------- ---------                            ---------------\nMicrosoft Graph     e2a3a72e-5f79-4c64-b1b1-878b674786c9 2026-12-10T23:05:40Z',
    triageSteps: [
      'Filter AV-005 findings for `Add app role assignment to service principal`.',
      'Translate `AppRoleId` to its permission string and assess tenant blast radius.',
      'Check `AADServicePrincipalSignInLogs` for unexpected source IPs using the app.',
      'Remove unapproved role assignments and review the granting administrator account.'
    ],
    verificationChecklist: [
      'Unapproved application permissions removed from the Service Principal.',
      'High-privilege Graph roles documented and restricted via least privilege.',
      'Managed identities or scoped Exchange RBAC evaluated where possible.'
    ],
    pitfalls: [
      'App role assignments do not show up when querying `Get-MgOauth2PermissionGrant`; always inspect `AppRoleAssignments` separately.'
    ],
    faqs: [
      { q: 'Does an application permission require a user to sign in?', a: 'No; daemon apps authenticate directly with app credentials or federated identities.' },
      { q: 'Can standard users grant app-only roles?', a: 'No; Privileged Role Admin or Global Admin rights are required for sensitive Graph app roles.' },
      { q: 'How can mailbox blast radius be reduced for daemon apps?', a: 'Apply RBAC for Applications in Exchange Online to scope access to specific mailboxes.' }
    ]
  },
  {
    slug: 'add-owner-to-application-hijacking-entra',
    layoutVariant: 'reference',
    seoTitle: 'Add Owner to Application Hijacking Risk',
    title: 'Monitoring Add Owner to Application Events in Entra Directory Logs',
    description: 'Detect risky ownership additions on Entra App Registrations before new owners can add credentials or modify redirect settings.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Add owner to application Entra',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'The "Add owner to application" audit record fires when a user or service principal receives ownership rights over an Entra App Registration. Owners can modify redirect URIs and manage app credentials without holding Global Administrator, making unexpected ownership additions on privileged apps a key early-warning indicator.',
    intro: [
      'Application ownership delegates significant control over a single app object while bypassing broad directory role alerts. That is why SOC teams monitor `Add owner to application` alongside credential and permission logs.',
      'Governance gaps arise when former employees, contractors, or shared accounts remain listed as owners on production automation apps.'
    ],
    deepDive: [
      'Prioritize ownership additions involving apps that hold elevated Microsoft Graph permissions or high user counts. Cross-check whether the newly added owner is an approved engineering team member or service principal.'
    ],
    scenario: [
      'An analyst spotted `Add owner to application` granting `temp.qa@contoso-demo.invalid` ownership of `Prod-HR-Connector` from `192.0.2.74`. Reviewing the event quickly prevented unauthorized credential or callback modifications.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Ownership delegation on app', 'Add owner to application'],
      ['targetResources[0]', 'Newly assigned owner principal', 'Non-engineering user or external guest'],
      ['targetResources[1]', 'Target App Registration name', 'App carrying elevated Graph roles'],
      ['initiatedBy', 'Principal granting ownership', 'Self-elevation or off-hours admin IP'],
      ['App credential follow-up', 'Subsequent secret/cert edits', 'Tightly timed credential modification']
    ],
    comparisonTitle: 'Governed App Ownership vs. Risky Delegation',
    comparisonHeaders: ['Factor', 'Managed DevOps Ownership', 'High-Risk Owner Addition'],
    comparisonRows: [
      ['Owner Type', 'Designated engineering group/owner', 'Individual contractor or stale account'],
      ['Target App Scope', 'Scoped dev or low-privilege app', 'Production app with directory/mail roles'],
      ['Approval Trail', 'Ticketed IAM request', 'No documented owner transition']
    ],
    jsonTitle: 'Sample Add Owner to Application Event',
    jsonSample: '{\n  "id": "dir-audit-1011",\n  "activityDateTime": "2026-12-11T10:15:30Z",\n  "activityDisplayName": "Add owner to application",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "app.admin@contoso-demo.invalid", "ipAddress": "192.0.2.74" } },\n  "targetResources": [{ "type": "User", "userPrincipalName": "temp.qa@contoso-demo.invalid" }, { "type": "Application", "displayName": "Prod-HR-Connector" }]\n}',
    jsonWalkthrough: [
      'Both the new owner and target application are listed cleanly in `targetResources`, simplifying asset-criticality triage.'
    ],
    commandTitle: 'Audit Current Owners of Privileged Apps',
    commandSample: 'AuditLogs\n| where OperationName == "Add owner to application"\n| project TimeGenerated, InitiatedBy, TargetResources\n\nGet-MgApplicationOwner -ApplicationId "<app-obj-id>" | Select-Object Id, AdditionalProperties',
    commandOutputTitle: 'Sample Application Owners Output',
    commandOutputSample: 'Id                                   UserPrincipalName\n--                                   -----------------\n1111aaaa-0000-4000-8000-000000001011 temp.qa@contoso-demo.invalid',
    triageSteps: [
      'Identify the target application and enumerate its active Graph permissions.',
      'Validate the new owner’s business justification with the application steward.',
      'Review subsequent `Update application` or credential events tied to the same app.',
      'Remove unapproved owners and schedule quarterly ownership attestations.'
    ],
    verificationChecklist: [
      'Unapproved owners stripped from the App Registration.',
      'No unauthorized secrets, certs, or redirect URIs added after ownership change.',
      'Orphaned apps assigned to accountable business owner groups.'
    ],
    pitfalls: [
      'Application ownership does not grant full tenant admin roles directly, yet owning a privileged app enables indirect impact equivalent to its API roles.'
    ],
    faqs: [
      { q: 'Can an app owner add client secrets without being an admin?', a: 'Yes, App Registration owners can add credentials and update URIs on that specific app.' },
      { q: 'Should service principals own other applications?', a: 'Only vetted CI/CD automation principals with strict change controls should hold ownership.' },
      { q: 'Does Entra support ownership on Enterprise Applications too?', a: 'Yes, Service Principal ownership logs separately as Add owner to service principal.' }
    ]
  },
  {
    slug: 'add-owner-to-service-principal-backdoor',
    layoutVariant: 'playbook',
    seoTitle: 'Add Owner to Service Principal Backdoor',
    title: 'Investigating Add Owner to Service Principal in Entra Audit Logs',
    description: 'Audit Entra ID Add owner to service principal events to spot risky delegated control over enterprise and multi-tenant applications.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Add owner to service principal Entra',
    mitreId: 'TA0003 / T1098',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-14',
    directAnswer: 'The "Add owner to service principal" audit record logs delegated ownership of a local Enterprise Application instance in Entra ID. Monitoring this event prevents unauthorized accounts from quietly managing SSO policies, user assignments, or local credentials on high-value internal and third-party enterprise apps.',
    intro: [
      'Even when a vendor hosts an application externally, its local Enterprise Application instance sits inside your Entra directory. Adding an owner grants direct management rights over that local Service Principal.',
      'Because analysts often focus only on App Registrations, `Add owner to service principal` provides an essential second line of visibility.'
    ],
    deepDive: [
      'Correlate ownership changes with `Add service principal credentials` and `Update service principal` events. Treat new owners on critical identity, backup, or automation service principals as high priority.'
    ],
    scenario: [
      'A SOC sweep caught `Add owner to service principal` assigning `dev.intern@contoso-demo.invalid` to `Enterprise-Backup-SP` from `198.51.100.103`. Prompt verification removed the misassigned owner before any credential or SSO setting changed.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Service principal ownership grant', 'Add owner to service principal'],
      ['targetResources[0]', 'Added owner user or principal', 'Unexpected user outside app owner team'],
      ['targetResources[1]', 'Enterprise app display name', 'High-privilege SaaS or backup connector'],
      ['initiatedBy', 'Granting admin or service', 'Verify change approval source'],
      ['Subsequent SP edits', 'Follow-on credential or flag changes', 'Tight correlation window after owner add']
    ],
    comparisonTitle: 'App Registration Owner vs. Service Principal Owner',
    comparisonHeaders: ['Object Controlled', 'App Registration Owner', 'Service Principal Owner'],
    comparisonRows: [
      ['Scope', 'Global app blueprint & manifest', 'Local tenant enterprise instance'],
      ['Common Impact', 'Redirect URIs, API scopes, app secrets', 'Local creds, SSO config, user access'],
      ['Audit Event', 'Add owner to application', 'Add owner to service principal']
    ],
    jsonTitle: 'Sample Add Owner to Service Principal Record',
    jsonSample: '{\n  "id": "dir-audit-1012",\n  "activityDateTime": "2026-12-11T17:22:08Z",\n  "activityDisplayName": "Add owner to service principal",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "cloud.admin@contoso-demo.invalid", "ipAddress": "198.51.100.103" } },\n  "targetResources": [{ "type": "User", "userPrincipalName": "dev.intern@contoso-demo.invalid" }, { "type": "ServicePrincipal", "displayName": "Enterprise-Backup-SP" }]\n}',
    jsonWalkthrough: [
      'Verify whether `dev.intern@contoso-demo.invalid` legitimately administers `Enterprise-Backup-SP` before allowing continued ownership.'
    ],
    commandTitle: 'Inspect Service Principal Owners via Graph & KQL',
    commandSample: 'AuditLogs\n| where OperationName == "Add owner to service principal"\n| project TimeGenerated, InitiatedBy, TargetResources\n\nGet-MgServicePrincipalOwner -ServicePrincipalId "<sp-obj-id>" | Select-Object Id',
    commandOutputTitle: 'Sample Service Principal Owner Check',
    commandOutputSample: 'Id\n--\n2222bbbb-0000-4000-8000-000000001012',
    triageSteps: [
      'Filter Entra Directory Audit logs for `Add owner to service principal`.',
      'Check the Service Principal’s active app roles and delegated permissions.',
      'Audit recent credential additions or assignment modifications on the same object.',
      'Remove unapproved owners and document least-privilege ownership controls.'
    ],
    verificationChecklist: [
      'Only approved stewards remain listed as Service Principal owners.',
      'No unauthorized credential additions or flag changes occurred.',
      'Alert coverage includes both App Registration and Service Principal owners.'
    ],
    pitfalls: [
      'Audit exports for first-party gallery apps can show automated provisioning owners immediately after app creation; focus on changes occurring long after initial onboarding.'
    ],
    faqs: [
      { q: 'Does a Service Principal owner see all tenant users?', a: 'Not automatically; ownership scopes strictly to managing that Enterprise Application.' },
      { q: 'Why audit both App and SP ownership events?', a: 'Controls differ across single-tenant blueprints and external multi-tenant enterprise apps.' },
      { q: 'Can ownership be removed without breaking SSO?', a: 'Yes, removing an owner affects management access only, not active sign-in flows.' }
    ]
  },
  {
    slug: 'add-member-to-group-privilege-escalation',
    layoutVariant: 'hunting',
    seoTitle: 'Add Member to Group Privilege Escalation',
    title: 'Hunting Add Member to Group for Entra Privilege Escalation',
    description: 'Monitor Entra ID Add member to group events targeting role-assignable groups, Conditional Access exclusions, and admin security groups.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Add member to group Entra audit',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-011', 'AV-006'],
    readTime: '7 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'The "Add member to group" audit log records additions to Entra security and Microsoft 365 groups. When targeting role-assignable groups, Conditional Access exclusion groups, or privileged app access groups, a single membership change quietly grants elevated permissions or bypasses security controls without logging a direct role assignment.',
    intro: [
      'Modern Entra tenants tie directory roles, MFA exclusions, and SaaS admin access directly to security groups. Consequently, `Add member to group` can carry the same security weight as direct role escalation.',
      'Alerting selectively on Tier-0 groups keeps SOC volume low while catching high-impact membership drift immediately.'
    ],
    deepDive: [
      'Maintain a watchlist of `isAssignableToRole = true` groups, CA exclusion groups, and privileged app groups. Correlate `targetResources` membership adds with unexpected user accounts or off-hours admin actions.'
    ],
    scenario: [
      'An analyst monitoring Tier-0 groups spotted `Add member to group` placing `sales.temp@contoso-demo.invalid` into `CA-Exclude-Legacy-Apps` initiated from `203.0.113.84`. Rapid rollback closed the policy exemption before sign-in exposure widened.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Group membership addition', 'Add member to group on Tier-0 group'],
      ['Group.DisplayName', 'Target group name', 'Matches role-assignable or CA-exclude list'],
      ['isAssignableToRole', 'Marks directory-role-capable group', 'True elevates blast radius to admin tier'],
      ['initiatedBy', 'Actor adding the member', 'Unexpected helpdesk or compromised IP'],
      ['Member UPN/ObjectId', 'Account added to group', 'External guest or mismatched department']
    ],
    comparisonTitle: 'Standard Collaboration Group vs. Tier-0 Security Group',
    comparisonHeaders: ['Characteristic', 'Normal Team Group', 'Privileged / Exclusion Group'],
    comparisonRows: [
      ['Impact of Add', 'Shared files or mailing list', 'Admin roles, MFA exemption, or SSO access'],
      ['Monitoring Tier', 'Routine lifecycle hygiene', 'High-priority SOC alerting'],
      ['Control Model', 'Self-service or manager approval', 'PIM for Groups and strict approvals']
    ],
    jsonTitle: 'Sample Add Member to Group Audit Event',
    jsonSample: '{\n  "id": "dir-audit-1013",\n  "activityDateTime": "2026-12-12T04:19:50Z",\n  "activityDisplayName": "Add member to group",\n  "category": "GroupManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "iam.helper@contoso-demo.invalid", "ipAddress": "203.0.113.84" } },\n  "targetResources": [{ "type": "User", "userPrincipalName": "sales.temp@contoso-demo.invalid" }, { "type": "Group", "displayName": "CA-Exclude-Legacy-Apps" }]\n}',
    jsonWalkthrough: [
      'Cross-referencing `CA-Exclude-Legacy-Apps` against the tenant’s Tier-0 group list immediately elevates this routine-looking operation.'
    ],
    commandTitle: 'Hunt Additions to Sensitive Groups via KQL',
    commandSample: 'let SensitiveGroups = dynamic(["CA-Exclude-Legacy-Apps","Tier0-GlobalAdmins"]);\nAuditLogs\n| where OperationName == "Add member to group"\n| mv-expand tr = TargetResources\n| where tr.displayName in (SensitiveGroups)\n| project TimeGenerated, InitiatedBy, Group=tr.displayName, TargetResources',
    commandOutputTitle: 'Sample Tier-0 Group Alert Output',
    commandOutputSample: 'TimeGenerated        Group                  TargetUser\n-------------        -----                  ----------\n2026-12-12T04:19:50Z CA-Exclude-Legacy-Apps sales.temp@contoso-demo.invalid',
    triageSteps: [
      'Cross-check target group ID against role-assignable and Conditional Access exclusion lists.',
      'Validate the change ticket and the identity of the initiating administrator.',
      'Inspect sign-in logs for the newly added member since membership activation.',
      'Remove unapproved members and move sensitive groups under PIM governance.'
    ],
    verificationChecklist: [
      'Unapproved member removed from the privileged or exclusion group.',
      'No lingering sessions or policy bypass sign-ins detected.',
      'Sensitive group watchlist updated with new policy exemptions.'
    ],
    pitfalls: [
      'Avoid alerting on every `Add member to group` tenant-wide; high noise hides genuine additions to exclusion and role-assignable groups.'
    ],
    faqs: [
      { q: 'Does adding a member to a role-assignable group log Add member to role?', a: 'No; Entra logs Add member to group, so defenders must monitor group membership directly.' },
      { q: 'How can CA exclusion groups stay protected?', a: 'Require PIM for Groups with approval and time-bound membership expiration.' },
      { q: 'Can nested groups obscure effective membership?', a: 'Not for role-assignable groups (nesting is disallowed), though standard CA groups can nest.' }
    ]
  },
  {
    slug: 'update-dynamic-group-rule-abuse-entra-logs',
    layoutVariant: 'reference',
    seoTitle: 'Update Dynamic Group Rule Abuse Entra Logs',
    title: 'Auditing Update Dynamic Group Rule Changes in Entra ID Logs',
    description: 'Detect broadened membershipRule syntax in Entra Update group audit logs to prevent accidental or unauthorized dynamic group expansion.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Update dynamic group rule Entra',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-011', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-15',
    directAnswer: 'Dynamic Entra groups evaluate attribute rules to populate membership automatically, emitting "Update group" with MembershipRule changes whenever logic is edited. Monitoring oldValue versus newValue catches overly broad predicates—such as matching all departments or guest accounts—that silently grant licenses, application access, or Conditional Access exemptions at scale.',
    intro: [
      'A single typo or unauthorized edit in a dynamic group’s membership rule can enroll thousands of unintended accounts within minutes. Because automatic membership updates run server-side, no individual helpdesk operator approves each addition.',
      'Reviewing `MembershipRule` diffs inside `Update group` logs is the fastest way to catch mass-enrollment drift.'
    ],
    deepDive: [
      'Pay special attention to rules introducing `ne` (not equal), wildcard contains filters, or removal of `userType eq "Member"` constraints on groups linked to licensing, VPN, or Conditional Access policies.'
    ],
    scenario: [
      'A Conditional Access exclusion group suddenly grew from 12 to 480 users after `Update group` modified `MembershipRule` from a specific department match to include broader attributes. Comparing `oldValue` and `newValue` pinpointed the edit by `iam.ops@contoso-demo.invalid` from `192.0.2.119`.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Group property modification', 'Update group containing MembershipRule'],
      ['MembershipRule (oldValue)', 'Previous targeting expression', 'Scoped to Member type and narrow attribute'],
      ['MembershipRule (newValue)', 'Updated dynamic rule logic', 'Broadened condition or guest inclusion'],
      ['Group.DisplayName', 'Affected dynamic group', 'Linked to apps, licenses, or CA policies'],
      ['MembershipRuleProcessingState', 'Rule engine toggle', 'Paused or restarted during testing']
    ],
    comparisonTitle: 'Scoped Dynamic Rule vs. Overly Broad Rule Edit',
    comparisonHeaders: ['Rule Property', 'Tightly Scoped Rule', 'Risky Broadened Rule'],
    comparisonRows: [
      ['User Type Filter', 'Explicitly requires Member accounts', 'Omits userType check (admits guests)'],
      ['Logic Operator', 'Specific eq / startsWith checks', 'Broad negation or catch-all OR clauses'],
      ['Linked Impact', 'Expected small population delta', 'Sudden spike in group member count']
    ],
    jsonTitle: 'Sample Dynamic Group Rule Edit in Entra JSON',
    jsonSample: '{\n  "id": "dir-audit-1014",\n  "activityDateTime": "2026-12-12T13:11:09Z",\n  "activityDisplayName": "Update group",\n  "category": "GroupManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "iam.ops@contoso-demo.invalid", "ipAddress": "192.0.2.119" } },\n  "targetResources": [{ "type": "Group", "displayName": "Corp-VPN-Access", "modifiedProperties": [{ "displayName": "MembershipRule", "oldValue": "(user.userType -eq \\"Member\\") and (user.department -eq \\"Engineering\\")", "newValue": "(user.department -ne \\"External\\")" }] }]\n}',
    jsonWalkthrough: [
      'Removing the `userType -eq "Member"` filter and switching to `-ne "External"` unintentionally expands VPN eligibility across unrelated accounts.'
    ],
    commandTitle: 'Detect Dynamic MembershipRule Edits in KQL',
    commandSample: 'AuditLogs\n| where OperationName == "Update group"\n| mv-expand tr = TargetResources\n| mv-expand mp = tr.modifiedProperties\n| where mp.displayName == "MembershipRule"\n| project TimeGenerated, Group=tr.displayName, Old=mp.oldValue, New=mp.newValue, InitiatedBy',
    commandOutputTitle: 'Sample Rule Diff Output',
    commandOutputSample: 'TimeGenerated        Group           Old                                        New\n-------------        -----           ---                                        ---\n2026-12-12T13:11:09Z Corp-VPN-Access (user.userType -eq "Member") and ...      (user.department -ne "External")',
    triageSteps: [
      'Locate `Update group` events carrying `MembershipRule` inside `modifiedProperties`.',
      'Compare previous and updated expressions to estimate unintended member expansion.',
      'Revert the rule immediately if linked to Conditional Access exclusions or privileged apps.',
      'Use Microsoft’s dynamic rule validation tool before re-publishing changes.'
    ],
    verificationChecklist: [
      'Dynamic group rule restored to intended narrow attribute scope.',
      'Membership count returned to expected baseline.',
      'Automated alerts configured for dynamic rule edits on sensitive groups.'
    ],
    pitfalls: [
      'Dynamic groups cannot be marked role-assignable in Entra ID, yet they frequently control licensing, SSO apps, and CA exclusion policies.'
    ],
    faqs: [
      { q: 'Can guest users match a dynamic rule accidentally?', a: 'Yes, if the rule omits an explicit `user.userType -eq "Member"` restriction.' },
      { q: 'Do dynamic updates log individual member adds too?', a: 'Yes, Microsoft Entra ID writes automated `Add member to group` events after rule evaluation.' },
      { q: 'Should sensitive CA exclusions use dynamic groups?', a: 'Static groups with PIM approval are generally safer for high-sensitivity exemptions.' }
    ]
  },
  {
    slug: 'add-conditional-access-policy-audit-logs',
    layoutVariant: 'playbook',
    seoTitle: 'Add Conditional Access Policy Audit Logs',
    title: 'Reviewing Add Conditional Access Policy Events in Entra Audit Logs',
    description: 'Audit Entra ID Add conditional access policy events to verify policy state, target scope, exclusions, and governance approvals.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Add conditional access policy audit log',
    mitreId: 'TA0005 / T1562',
    relatedRules: ['AV-006'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'Creating a Conditional Access policy writes an "Add conditional access policy" audit event in Entra ID capturing the policy display name, initial state (enabled, report-only, or disabled), and JSON conditions. Auditing new policies catches conflicting rules, overly broad exclusions, or misconfigured grant controls before they affect tenant sign-ins.',
    intro: [
      'Conditional Access acts as Entra ID’s primary policy engine governing MFA, compliant devices, and location restrictions. Every new policy triggers an `Add conditional access policy` record under the `Policy` category.',
      'Reviewing newly created policies ensures changes begin in report-only mode with documented rollback procedures.'
    ],
    deepDive: [
      'Inspect `state`, `includeUsers`, `excludeUsers`, and `grantControls` inside `modifiedProperties`. Verify that emergency break-glass accounts are safely excluded while preventing unexpected exemptions for broader roles.'
    ],
    scenario: [
      'A new policy named "Legacy-Partner-Allow" appeared directly in `enabled` state, created by `ca.admin@contoso-demo.invalid` from `198.51.100.144`. Reviewing the full policy JSON in AuditVane flagged broad exclusions before rollout confusion escalated.'
    ],
    fieldTable: [
      ['activityDisplayName', 'CA policy creation event', 'Add conditional access policy'],
      ['state', 'enabled, disabled, or reportOnly', 'Skipped report-only testing phase'],
      ['conditions.users.excludeUsers', 'Exempt accounts or groups', 'Unexpected non-emergency exclusions'],
      ['grantControls', 'MFA, compliance, or block actions', 'Permissive control or misconfigured OR logic'],
      ['initiatedBy', 'Admin deploying the policy', 'Unverified source IP or off-hours edit']
    ],
    comparisonTitle: 'Report-Only Staging vs. Direct Enabled Deployment',
    comparisonHeaders: ['Attribute', 'Staged Rollout', 'Risky Direct Deployment'],
    comparisonRows: [
      ['Initial State', 'enabledForReportingButNotEnforced', 'enabled immediately for all users'],
      ['Impact Validation', 'Telemetry verified before enforcement', 'Potential lockout or blind spots'],
      ['Review Process', 'Peer-reviewed via change ticket', 'Ad hoc portal creation']
    ],
    jsonTitle: 'Sample Add Conditional Access Policy Audit Event',
    jsonSample: '{\n  "id": "dir-audit-1015",\n  "activityDateTime": "2026-12-13T10:04:19Z",\n  "activityDisplayName": "Add conditional access policy",\n  "category": "Policy",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "ca.admin@contoso-demo.invalid", "ipAddress": "198.51.100.144" } },\n  "targetResources": [{ "type": "Policy", "displayName": "Legacy-Partner-Allow", "modifiedProperties": [{ "displayName": "ConditionalAccessPolicy", "newValue": "{\\"state\\":\\"enabled\\",\\"displayName\\":\\"Legacy-Partner-Allow\\"}" }] }]\n}',
    jsonWalkthrough: [
      'Audit the serialized `ConditionalAccessPolicy` object inside `modifiedProperties` to inspect exclusions, apps, and grant requirements.'
    ],
    commandTitle: 'List Newly Added Conditional Access Policies',
    commandSample: 'AuditLogs\n| where OperationName == "Add conditional access policy"\n| project TimeGenerated, InitiatedBy, TargetResources, Result\n\nGet-MgIdentityConditionalAccessPolicy | Select-Object DisplayName, State, CreatedDateTime',
    commandOutputTitle: 'Sample CA Policy Inventory Output',
    commandOutputSample: 'DisplayName          State   CreatedDateTime\n-----------          -----   ---------------\nLegacy-Partner-Allow enabled 2026-12-13T10:04:19Z',
    triageSteps: [
      'Inspect `Add conditional access policy` records and extract the policy JSON snapshot.',
      'Confirm `state` aligns with staged rollout policy (`reportOnly` first).',
      'Review excluded users, groups, and named locations for scope creep.',
      'Coordinate with policy owners to adjust or disable unapproved rules.'
    ],
    verificationChecklist: [
      'New policy matches approved IAM architecture and ticket scope.',
      'Break-glass accounts remain safely excluded without adding extra exemptions.',
      'Sign-in logs checked for unintended blocks or bypasses.'
    ],
    pitfalls: [
      'Multiple Conditional Access policies combine logically with AND semantics across policies; a permissive new policy does not override a block policy, though missing targets can leave gaps.'
    ],
    faqs: [
      { q: 'Does Entra recommend creating new CA policies in report-only mode first?', a: 'Yes; report-only evaluates sign-in impact safely before enforcing blocks or prompts.' },
      { q: 'Which roles can create Conditional Access policies?', a: 'Conditional Access Administrators, Security Administrators, and Global Administrators.' },
      { q: 'Can CA policy JSON be stored in version control?', a: 'Yes, exporting policies as code helps detect configuration drift quickly.' }
    ]
  },
  {
    slug: 'update-conditional-access-policy-weakening',
    layoutVariant: 'hunting',
    seoTitle: 'Update Conditional Access Policy Weakening',
    title: 'Detecting Conditional Access Policy Weakening in Entra Update Logs',
    description: 'Catch silent weakening in Entra ID Update conditional access policy logs—such as exclusions added, states disabled, or MFA weakened.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Update conditional access policy Entra',
    mitreId: 'TA0005 / T1562',
    relatedRules: ['AV-006'],
    readTime: '7 min read',
    published: '2026-12-13',
    updated: '2026-12-16',
    directAnswer: 'The "Update conditional access policy" audit event records both old and new JSON definitions whenever an Entra access rule changes. Comparing those snapshots exposes high-risk weakenings—such as flipping state from enabled to disabled/report-only, appending excluded users or locations, or relaxing device and MFA requirements.',
    intro: [
      'Deleting a policy creates obvious noise, whereas editing an existing Conditional Access policy to exclude one user or revert to report-only mode attracts far less attention.',
      'Fortunately, Entra includes both `oldValue` and `newValue` JSON snapshots inside `Update conditional access policy` audit events.'
    ],
    deepDive: [
      'Diff policy attributes programmatically rather than reading summaries alone. Focus on `state` downgrades, additions to `excludeUsers`/`excludeGroups`/`excludeLocations`, and removals inside `grantControls.builtInControls`.'
    ],
    scenario: [
      'At 02:14 UTC, `Update conditional access policy` edited `Require-MFA-All-Users`, switching `state` from `enabled` to `enabledForReportingButNotEnforced` via `net.admin@contoso-demo.invalid` from `203.0.113.149`. Diffing the snapshot revealed the silent downgrade immediately.'
    ],
    fieldTable: [
      ['state (old -> new)', 'Enforcement toggle transition', 'enabled -> disabled or report-only'],
      ['excludeUsers / excludeGroups', 'Added exemption list', 'New accounts exempted from MFA policy'],
      ['excludeLocations', 'Trusted network carve-outs', 'Unapproved IP range exempted'],
      ['grantControls', 'Required authentication controls', 'mfa or compliantDevice removed'],
      ['initiatedBy.user.ipAddress', 'Admin IP submitting edit', 'Anomalous or off-hours source IP']
    ],
    comparisonTitle: 'Hardening Edit vs. Policy Weakening Edit',
    comparisonHeaders: ['Change Type', 'Hardening Modification', 'High-Risk Weakening'],
    comparisonRows: [
      ['State', 'reportOnly -> enabled', 'enabled -> reportOnly / disabled'],
      ['Exclusions', 'Removed stale exception', 'Added user, group, or location'],
      ['Controls', 'Added phishing-resistant MFA', 'Removed MFA or device compliance']
    ],
    jsonTitle: 'Sample Update Conditional Access Policy Diff Record',
    jsonSample: '{\n  "id": "dir-audit-1016",\n  "activityDateTime": "2026-12-13T02:14:55Z",\n  "activityDisplayName": "Update conditional access policy",\n  "category": "Policy",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "net.admin@contoso-demo.invalid", "ipAddress": "203.0.113.149" } },\n  "targetResources": [{ "type": "Policy", "displayName": "Require-MFA-All-Users", "modifiedProperties": [{ "displayName": "ConditionalAccessPolicy", "oldValue": "{\\"state\\":\\"enabled\\"}", "newValue": "{\\"state\\":\\"enabledForReportingButNotEnforced\\"}" }] }]\n}',
    jsonWalkthrough: [
      'A policy switched to `enabledForReportingButNotEnforced` still appears intact in overview lists while no longer blocking or prompting sign-ins.'
    ],
    commandTitle: 'Diff Conditional Access Policy Updates in KQL',
    commandSample: 'AuditLogs\n| where OperationName == "Update conditional access policy"\n| mv-expand tr = TargetResources\n| mv-expand mp = tr.modifiedProperties\n| project TimeGenerated, Policy=tr.displayName, Old=mp.oldValue, New=mp.newValue, InitiatedBy',
    commandOutputTitle: 'Sample Policy Downgrade Alert',
    commandOutputSample: 'TimeGenerated        Policy                Old                  New\n-------------        ------                ---                  ---\n2026-12-13T02:14:55Z Require-MFA-All-Users {"state":"enabled"}  {"state":"enabledForReportingButNotEnforced"}',
    triageSteps: [
      'Compare `oldValue` and `newValue` JSON snapshots inside AuditVane or Sentinel.',
      'Check if `state`, `exclude*`, or `grantControls` reduced enforcement strength.',
      'Verify whether the administrator account exhibits suspicious sign-ins.',
      'Restore the previous baseline policy and review sign-ins during the exposure window.'
    ],
    verificationChecklist: [
      'Policy restored to `enabled` with approved exclusions only.',
      'Sign-in logs inspected across the window of weakened enforcement.',
      'SIEM rule monitors all CA policy state downgrades and new exclusions.'
    ],
    pitfalls: [
      'Switching a policy to report-only mode keeps it visible with green audit status; always alert on the exact `state` field rather than deletion alone.'
    ],
    faqs: [
      { q: 'Does Entra keep version history of old CA policy JSON?', a: 'Directory audit logs preserve oldValue snapshots within your retention window; also back up policies externally.' },
      { q: 'Why alert on report-only transitions?', a: 'Report-only disables enforcement silently without triggering delete alerts.' },
      { q: 'Can CA policy edits be approved via workflow?', a: 'Teams often manage CA changes as code with pull-request reviews and Graph deployment pipelines.' }
    ]
  },
  {
    slug: 'delete-conditional-access-policy-alerting',
    layoutVariant: 'walkthrough',
    seoTitle: 'Delete Conditional Access Policy Alerting',
    title: 'Alerting on Delete Conditional Access Policy Events in Entra ID',
    description: 'Configure reliable SOC monitoring and rapid recovery after Delete conditional access policy events occur in Microsoft Entra ID.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Delete conditional access policy Entra',
    mitreId: 'TA0005 / T1562',
    relatedRules: ['AV-006', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Deleting a Conditional Access policy emits "Delete conditional access policy" in Entra directory audit logs and immediately removes its access restrictions from future sign-ins. Because Entra provides limited built-in rollback after deletion, SOC teams combine real-time alerting, archived JSON snapshots, and actor session reviews for rapid restoration.',
    intro: [
      'Removing a baseline Conditional Access policy instantly widens exposure across MFA, device compliance, or legacy authentication blocks. Every removal writes a high-signal `Delete conditional access policy` log.',
      'Maintaining current offline backups of policy JSON simplifies accurate reconstruction if an authorized cleanup goes wrong or an unauthorized deletion occurs.'
    ],
    deepDive: [
      'Inspect `oldValue` inside the deletion event to verify which applications, users, and grant controls disappeared, then check the initiating principal’s sign-in history immediately.'
    ],
    scenario: [
      'A high-priority alert fired on `Delete conditional access policy` for `Block-Legacy-Auth` triggered by `sec.admin@contoso-demo.invalid` from `192.0.2.198`. Responders redeployed the policy from backup JSON and audited the admin account for unauthorized access.'
    ],
    fieldTable: [
      ['activityDisplayName', 'CA policy removal', 'Delete conditional access policy'],
      ['targetResources.displayName', 'Deleted policy name', 'Core baseline MFA or block policy'],
      ['modifiedProperties.oldValue', 'Final snapshot before removal', 'Provides reconstruction blueprint'],
      ['initiatedBy', 'Admin deleting the policy', 'Unfamiliar IP or unscheduled time'],
      ['Sign-in impact', 'Immediate policy absence', 'Legacy or uncompliant sign-ins succeed']
    ],
    comparisonTitle: 'Policy Deletion Recovery Options',
    comparisonHeaders: ['Backup Source', 'Restoration Speed', 'Completeness'],
    comparisonRows: [
      ['Git / Infrastructure-as-Code', 'Fast automated redeploy', 'Complete settings and naming'],
      ['Entra Audit oldValue Snapshot', 'Manual Graph recreation', 'Captures core pre-delete properties'],
      ['No Backup', 'Slow manual rebuild', 'High risk of missing conditions']
    ],
    jsonTitle: 'Sample Delete Conditional Access Policy Record',
    jsonSample: '{\n  "id": "dir-audit-1017",\n  "activityDateTime": "2026-12-14T06:08:21Z",\n  "activityDisplayName": "Delete conditional access policy",\n  "category": "Policy",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "sec.admin@contoso-demo.invalid", "ipAddress": "192.0.2.198" } },\n  "targetResources": [{ "type": "Policy", "displayName": "Block-Legacy-Auth", "modifiedProperties": [{ "displayName": "ConditionalAccessPolicy", "oldValue": "{\\"state\\":\\"enabled\\",\\"displayName\\":\\"Block-Legacy-Auth\\"}" }] }]\n}',
    jsonWalkthrough: [
      'Verify the `oldValue` state was `enabled`, confirming enforcement stopped immediately upon deletion.'
    ],
    commandTitle: 'Alert Query for Deleted Conditional Access Policies',
    commandSample: 'AuditLogs\n| where OperationName == "Delete conditional access policy"\n| project TimeGenerated, Policy=TargetResources[0].displayName, InitiatedBy, Result, CorrelationId',
    commandOutputTitle: 'Sample Deletion Alert Row',
    commandOutputSample: 'TimeGenerated        Policy             Result  InitiatedBy\n-------------        ------             ------  -----------\n2026-12-14T06:08:21Z Block-Legacy-Auth  success sec.admin@contoso-demo.invalid',
    triageSteps: [
      'Trigger immediate SOC escalation for any `Delete conditional access policy` event.',
      'Check `oldValue` and backed-up policy JSON to assess lost security controls.',
      'Audit the deleting admin account and source IP for anomalous sign-in risk.',
      'Restore the deleted policy and sweep `SigninLogs` during the unprotected interval.'
    ],
    verificationChecklist: [
      'Deleted policy recreated and confirmed `enabled`.',
      'Gap window reviewed for legacy auth or non-MFA sign-ins.',
      'Automated JSON backups refreshed for all active CA policies.'
    ],
    pitfalls: [
      'Deleting a policy removes its ID permanently; any reporting scripts pinned to the old policy GUID must be updated after recreation.'
    ],
    faqs: [
      { q: 'Is there a recycle bin for deleted Conditional Access policies?', a: 'Recent Entra features support soft delete on supported tenants, though external JSON backups remain essential.' },
      { q: 'Are active user sessions affected immediately?', a: 'Existing tokens continue until refresh or revocation; new sign-in checks lose the deleted control immediately.' },
      { q: 'Which AuditVane rule catches policy anomalies?', a: 'Rule AV-006 tracks Conditional Access anomalies and policy-related enforcement gaps.' }
    ]
  },
  {
    slug: 'add-named-location-trusted-ip-bypass-entra',
    layoutVariant: 'playbook',
    seoTitle: 'Add Named Location Trusted IP Bypass',
    title: 'Investigating Add Named Location Events in Entra Audit Logs',
    description: 'Audit Entra ID Add named location logs to catch unapproved trusted IP ranges or country entries affecting Conditional Access logic.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Add named location Entra audit log',
    mitreId: 'TA0005 / T1562',
    relatedRules: ['AV-006'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-17',
    directAnswer: 'The "Add named location" audit event logs creation of IP CIDR ranges or country definitions referenced by Entra Conditional Access policies. Marking an unverified external range as isTrusted=true can accidentally or deliberately exempt traffic from MFA prompts, risk checks, or geographic block rules across the directory.',
    intro: [
      'Conditional Access relies on Named Locations to distinguish corporate offices from untrusted external networks. Creating a new location marked trusted quietly broadens the allowlist used by multiple policies simultaneously.',
      'Auditing `Add named location` ensures every trusted CIDR block belongs strictly to verified corporate egress infrastructure.'
    ],
    deepDive: [
      'Check `isTrusted` and review every CIDR entry inside `ipRanges`. Broad masks (such as `/8` or `/16`) or external cloud provider ranges demand immediate validation with network engineering.'
    ],
    scenario: [
      'An alert captured `Add named location` creating "Branch-VPN-Temp" with `203.0.113.0/24` marked `isTrusted = true` by `net.temp@contoso-demo.invalid`. Network engineers confirmed the prefix did not match any corporate VPN, and the location was removed immediately.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Named location creation', 'Add named location marked trusted'],
      ['isTrusted', 'Bypasses certain MFA/risk rules', 'Set to true on unverified range'],
      ['ipRanges.cidrAddress', 'IPv4/IPv6 CIDR definition', 'Unrecognized ASN or overly wide mask'],
      ['countriesAndRegions', 'Geo-based location group', 'Unexpected high-risk regions included'],
      ['initiatedBy', 'Admin creating location', 'Outside network change ticket']
    ],
    comparisonTitle: 'Verified Corporate Location vs. Unapproved Trusted Range',
    comparisonHeaders: ['Attribute', 'Corporate Egress Range', 'Suspicious Trusted Location'],
    comparisonRows: [
      ['Ownership', 'Registered corporate static IP block', 'Unknown external or cloud range'],
      ['isTrusted Flag', 'False unless explicitly required', 'True causing silent MFA/risk bypass'],
      ['Change Approval', 'Network engineering ticket', 'No matching IP allocation record']
    ],
    jsonTitle: 'Sample Add Named Location Audit Record',
    jsonSample: '{\n  "id": "dir-audit-1018",\n  "activityDateTime": "2026-12-14T19:42:10Z",\n  "activityDisplayName": "Add named location",\n  "category": "Policy",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "net.temp@contoso-demo.invalid", "ipAddress": "203.0.113.90" } },\n  "targetResources": [{ "type": "Policy", "displayName": "Branch-VPN-Temp", "modifiedProperties": [{ "displayName": "NamedLocation", "newValue": "{\\"isTrusted\\":true,\\"ipRanges\\":[{\\"cidrAddress\\":\\"203.0.113.0/24\\"}]}" }] }]\n}',
    jsonWalkthrough: [
      'Even a single `/24` marked `isTrusted: true` can bypass trusted-location exclusions embedded in multiple Conditional Access policies.'
    ],
    commandTitle: 'Audit Trusted Named Locations via Graph',
    commandSample: 'AuditLogs\n| where OperationName == "Add named location"\n| project TimeGenerated, InitiatedBy, TargetResources\n\nGet-MgIdentityConditionalAccessNamedLocation | Select-Object DisplayName, Id, AdditionalProperties',
    commandOutputTitle: 'Sample Named Location Check',
    commandOutputSample: 'DisplayName      IsTrusted\n-----------      ---------\nBranch-VPN-Temp  True',
    triageSteps: [
      'Inspect `Add named location` entries focusing on `isTrusted = true`.',
      'Verify every CIDR prefix or country code against network engineering records.',
      'Check which Conditional Access policies reference `All trusted locations`.',
      'Remove unapproved locations and audit sign-ins originating from those IPs.'
    ],
    verificationChecklist: [
      'Unverified trusted location deleted from Entra ID.',
      'No anomalous sign-ins bypassed MFA using the added IP range.',
      'CA policies reviewed to reduce unnecessary trusted-location MFA exemptions.'
    ],
    pitfalls: [
      'Policies targeting "All trusted locations" inherit newly trusted Named Locations automatically—no separate CA policy edit event fires.'
    ],
    faqs: [
      { q: 'Does marking a Named Location trusted automatically bypass MFA?', a: 'Yes, for policies configured to exclude "All trusted locations" or reduce risk prompts.' },
      { q: 'Should corporate offices still require MFA?', a: 'Microsoft Zero Trust guidance recommends MFA even from corporate network locations.' },
      { q: 'Are country-based locations eligible for isTrusted?', a: 'No; trusted marking applies to IP-based Named Locations.' }
    ]
  },
  {
    slug: 'update-named-location-whitelisting-entra',
    layoutVariant: 'hunting',
    seoTitle: 'Update Named Location Silent Whitelisting',
    title: 'Hunting Update Named Location Silent Whitelisting in Entra Logs',
    description: 'Detect quiet CIDR additions and isTrusted flips in Entra Update named location logs that widen Conditional Access exemptions.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Update named location Entra audit',
    mitreId: 'TA0005 / T1562',
    relatedRules: ['AV-006'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Editing an existing Named Location triggers "Update named location" in Entra directory audit logs without updating dependent Conditional Access policies. Comparing oldValue and newValue detects quietly appended CIDR addresses, widened subnet masks, or isTrusted toggled true—preventing silent whitelisting inside approved corporate location definitions.',
    intro: [
      'Appending one external IP block to an established "HQ-Corporate-IPs" location is far less noticeable than creating a brand-new Named Location. Every policy trusting HQ automatically inherits the edit.',
      'Routine diffing of `Update named location` entries protects against quiet allowlist drift.'
    ],
    deepDive: [
      'Extract both `oldValue` and `newValue` JSON arrays and highlight newly added `cidrAddress` items or changes to `isTrusted`. Pair findings with sign-in telemetry from those exact prefixes.'
    ],
    scenario: [
      'A SOC query reviewing `Update named location` flagged `HQ-Corporate-IPs` gaining `198.51.100.200/32` at 01:05 UTC via `net.ops@contoso-demo.invalid`. Because no branch router owned that `/32`, responders removed it and reset the admin session.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Named location modification', 'Update named location on trusted object'],
      ['oldValue.ipRanges', 'Previous approved CIDRs', 'Known corporate egress blocks'],
      ['newValue.ipRanges', 'Updated IP range array', 'New /32 or wide subnet appended'],
      ['isTrusted change', 'Trust status toggle', 'Flipped from false to true'],
      ['initiatedBy', 'Actor editing location', 'Off-hours or unapproved network admin']
    ],
    comparisonTitle: 'Planned ISP Migration vs. Silent IP Addition',
    comparisonHeaders: ['Signal', 'Authorized Egress Change', 'Suspicious Whitelisting'],
    comparisonRows: [
      ['Added Prefix', 'Matches ISP handoff ticket', 'Unowned /32 or external VPS range'],
      ['Change Timing', 'Scheduled maintenance window', 'Unannounced off-hours edit'],
      ['Follow-Up Logins', 'Normal corporate device traffic', 'Unrecognized user-agents or risk flags']
    ],
    jsonTitle: 'Sample Update Named Location Audit JSON',
    jsonSample: '{\n  "id": "dir-audit-1019",\n  "activityDateTime": "2026-12-15T01:05:33Z",\n  "activityDisplayName": "Update named location",\n  "category": "Policy",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "net.ops@contoso-demo.invalid", "ipAddress": "198.51.100.51" } },\n  "targetResources": [{ "type": "Policy", "displayName": "HQ-Corporate-IPs", "modifiedProperties": [{ "displayName": "NamedLocation", "oldValue": "[{\\"cidrAddress\\":\\"192.0.2.0/24\\"}]", "newValue": "[{\\"cidrAddress\\":\\"192.0.2.0/24\\"},{\\"cidrAddress\\":\\"198.51.100.200/32\\"}]" }] }]\n}',
    jsonWalkthrough: [
      'A single `/32` appended to a trusted HQ object leaves Conditional Access policy names completely unchanged while exempting that exact IP.'
    ],
    commandTitle: 'Diff Named Location Changes in KQL',
    commandSample: 'AuditLogs\n| where OperationName == "Update named location"\n| mv-expand tr = TargetResources\n| mv-expand mp = tr.modifiedProperties\n| project TimeGenerated, Location=tr.displayName, Old=mp.oldValue, New=mp.newValue, InitiatedBy',
    commandOutputTitle: 'Sample Location Diff Output',
    commandOutputSample: 'TimeGenerated        Location         AddedRange\n-------------        --------         ----------\n2026-12-15T01:05:33Z HQ-Corporate-IPs 198.51.100.200/32',
    triageSteps: [
      'Diff `oldValue` against `newValue` inside `Update named location` records.',
      'Confirm every added CIDR or country belongs to verified corporate infrastructure.',
      'Query `SigninLogs` for any authentications arriving from newly appended ranges.',
      'Revert unauthorized edits and verify admin account integrity.'
    ],
    verificationChecklist: [
      'Unapproved CIDR entries removed from the Named Location.',
      'Sign-ins from added IP addresses audited for risk indicators.',
      'Named Location diffs tracked via scheduled SOC detection.'
    ],
    pitfalls: [
      'Entra automatically removes trusted IPs only if manually edited; expired ISP leases left in Named Locations create stale exposure.'
    ],
    faqs: [
      { q: 'Does updating a Named Location emit a Conditional Access policy update?', a: 'No; only Update named location fires, so alert directly on location edits.' },
      { q: 'How often should Named Locations be audited?', a: 'Review diffs continuously via SIEM and reconcile full CIDR lists quarterly.' },
      { q: 'Can country-based Named Locations also be widened?', a: 'Yes; monitor country code additions similarly for geo-blocking policies.' }
    ]
  },
  {
    slug: 'update-authorization-policy-consent-drift',
    layoutVariant: 'reference',
    seoTitle: 'Update Authorization Policy Consent Drift',
    title: 'Tracking Update Authorization Policy Consent Drift in Entra Logs',
    description: 'Audit Entra ID Update authorization policy events to catch relaxed user consent, guest invite rules, or app registration defaults.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Update authorization policy Entra',
    mitreId: 'TA0005 / T1562',
    relatedRules: ['AV-005', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-18',
    directAnswer: 'The "Update authorization policy" record captures tenant-wide changes governing whether standard users can register applications, consent to third-party apps, invite B2B guests, or read directory data. Auditing this event immediately detects silent baseline drift that weakens default Entra ID tenant protections across all accounts.',
    intro: [
      'Hardened Entra tenants lock down user consent, app registrations, and guest invitations inside the global Authorization Policy. One unapproved flip re-opens those self-service paths tenant-wide.',
      'Because tenant settings change rarely, every `Update authorization policy` record merits prompt verification.'
    ],
    deepDive: [
      'Check `defaultUserRolePermissions.allowedToCreateApps`, `permissionGrantPolicyIdsAssignedToDefaultUserRole`, and `allowInvitesFrom`. Any broadening away from admin-managed defaults warrants immediate ticket verification.'
    ],
    scenario: [
      'Following a weekend maintenance window, `Update authorization policy` changed `allowedToCreateApps` from `false` to `true` via `global.admin@contoso-demo.invalid` from `192.0.2.212`. Catching the drift Monday morning restored least-privilege defaults before shadow apps multiplied.'
    ],
    fieldTable: [
      ['allowedToCreateApps', 'Controls non-admin app registrations', 'Changed from false to true'],
      ['permissionGrantPolicyIds...', 'Controls user OAuth consent policy', 'Re-enabled legacy broad user consent'],
      ['allowInvitesFrom', 'Governs B2B guest invitation rights', 'Opened to everyone including guests'],
      ['blockMsolPowerShell', 'Restricts legacy MSOL access', 'Relaxed unexpectedly'],
      ['initiatedBy', 'Privileged actor making edit', 'Unexpected Global Admin session']
    ],
    comparisonTitle: 'Hardened Authorization Policy vs. Drifted Defaults',
    comparisonHeaders: ['Setting', 'Hardened Baseline', 'Relaxed Drift'],
    comparisonRows: [
      ['User App Registration', 'Disabled (admin/DevOps only)', 'Enabled for all directory users'],
      ['User OAuth Consent', 'Admin consent workflow only', 'Broad self-service consent allowed'],
      ['Guest Invites', 'Designated inviter role only', 'All users and guests permitted']
    ],
    jsonTitle: 'Sample Update Authorization Policy Record',
    jsonSample: '{\n  "id": "dir-audit-1020",\n  "activityDateTime": "2026-12-15T20:18:45Z",\n  "activityDisplayName": "Update authorization policy",\n  "category": "Policy",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "global.admin@contoso-demo.invalid", "ipAddress": "192.0.2.212" } },\n  "targetResources": [{ "type": "Policy", "displayName": "Authorization Policy", "modifiedProperties": [{ "displayName": "DefaultUserRolePermissions.AllowedToCreateApps", "oldValue": "[false]", "newValue": "[true]" }] }]\n}',
    jsonWalkthrough: [
      'Flipping `AllowedToCreateApps` to `true` silently alters permissions for every employee simultaneously.'
    ],
    commandTitle: 'Check Current Tenant Authorization Policy via Graph',
    commandSample: 'AuditLogs\n| where OperationName == "Update authorization policy"\n| project TimeGenerated, InitiatedBy, TargetResources\n\nGet-MgPolicyAuthorizationPolicy | Select-Object AllowInvitesFrom, @{N="CreateApps";E={$_.DefaultUserRolePermissions.AllowedToCreateApps}}',
    commandOutputTitle: 'Sample Policy Baseline Output',
    commandOutputSample: 'AllowInvitesFrom       CreateApps\n----------------       ----------\nadminsAndGuestInviters True',
    triageSteps: [
      'Review every `Update authorization policy` property delta against baseline documentation.',
      'Confirm approval and business justification with IAM leadership.',
      'Check for apps, consents, or guest invites created while settings were relaxed.',
      'Revert unauthorized policy relaxations promptly.'
    ],
    verificationChecklist: [
      'Tenant authorization defaults match CIS/Microsoft security baselines.',
      'Activity during any relaxed window audited for unauthorized creations.',
      'Alert configured for every future Authorization Policy mutation.'
    ],
    pitfalls: [
      'Microsoft occasionally adds new fields to the Authorization Policy object; filter diffs specifically to security-relevant attributes.'
    ],
    faqs: [
      { q: 'Does disabling AllowedToCreateApps stop existing apps?', a: 'No; it only prevents non-admin users from registering new applications.' },
      { q: 'Can standard users modify Authorization Policy?', a: 'No; changes require Global Administrator or equivalent policy privileges.' },
      { q: 'Why watch consent drift closely?', a: 'Relaxing consent settings re-exposes employees to illicit OAuth consent requests.' }
    ]
  },
  {
    slug: 'update-cross-tenant-access-policy-abuse',
    layoutVariant: 'playbook',
    seoTitle: 'Update Cross-Tenant Access Policy Abuse',
    title: 'Auditing Update Cross-Tenant Access Policy Events in Entra ID',
    description: 'Monitor Entra ID cross-tenant access policy edits to verify B2B trust settings, MFA claim acceptance, and external tenant scopes.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Update cross-tenant access policy Entra',
    mitreId: 'TA0003 / T1078',
    relatedRules: ['AV-006', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'Entra ID logs cross-tenant access policy edits whenever inbound or outbound B2B collaboration, direct connect, or inbound MFA/device trust settings change for external tenants. Auditing these records prevents unauthorized acceptance of external MFA claims or overly permissive cross-tenant collaboration with unvetted Microsoft 365 organizations.',
    intro: [
      'Cross-tenant access settings streamline B2B collaboration by letting partners trust each other’s MFA and compliant device claims. Misconfiguring those inbound trust flags transfers authentication assurance to an external tenant.',
      'Monitoring policy updates ensures trust relationships remain strictly limited to vetted partner organizations.'
    ],
    deepDive: [
      'Inspect partner `tenantId`, `inboundTrust.isMfaAccepted`, `isCompliantDeviceAccepted`, and `b2bCollaborationInbound` rules. Reject broad default trust settings that accept MFA claims from all unknown external tenants.'
    ],
    scenario: [
      'An audit record showed an inbound cross-tenant rule trusting MFA and device claims from an unknown external tenant GUID, edited by `b2b.admin@contoso-demo.invalid` from `203.0.113.175`. Removing the unapproved partner trust restored local MFA enforcement immediately.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Cross-tenant policy modification', 'Partner or default B2B policy updated'],
      ['partnerTenantId', 'External organization GUID', 'Unrecognized tenant outside partner list'],
      ['inboundTrust.isMfaAccepted', 'Accepts partner MFA claim', 'Enabled for unvetted external tenant'],
      ['b2bCollaborationInbound', 'Allows inbound guest access', 'Overly broad all-apps or all-users allow'],
      ['initiatedBy', 'Admin modifying B2B trust', 'Verify change control approval']
    ],
    comparisonTitle: 'Vetted Partner Trust vs. Unapproved Cross-Tenant Trust',
    comparisonHeaders: ['Control', 'Approved Partner Config', 'Risky Configuration'],
    comparisonRows: [
      ['Target Scope', 'Named partner GUID, specific apps', 'Default policy open to all tenants'],
      ['Inbound MFA Trust', 'Verified partner security posture', 'Blindly trusts unknown tenant claims'],
      ['Lifecycle Review', 'Annual partner reassessment', 'Unmonitored permanent trust']
    ],
    jsonTitle: 'Sample Cross-Tenant Access Policy Update JSON',
    jsonSample: '{\n  "id": "dir-audit-1021",\n  "activityDateTime": "2026-12-16T11:32:07Z",\n  "activityDisplayName": "Update cross-tenant access policy",\n  "category": "Policy",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "b2b.admin@contoso-demo.invalid", "ipAddress": "203.0.113.175" } },\n  "targetResources": [{ "type": "Policy", "displayName": "Partner-CrossTenant-Config", "modifiedProperties": [{ "displayName": "InboundTrust.IsMfaAccepted", "oldValue": "[false]", "newValue": "[true]" }] }]\n}',
    jsonWalkthrough: [
      'Enabling `InboundTrust.IsMfaAccepted` shifts MFA verification trust to the partner tenant’s identity controls.'
    ],
    commandTitle: 'Inspect Partner Cross-Tenant Trust Settings',
    commandSample: 'AuditLogs\n| where OperationName has "cross-tenant"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources\n\nGet-MgPolicyCrossTenantAccessPolicyPartner | Select-Object TenantId, InboundTrust',
    commandOutputTitle: 'Sample Partner Trust Output',
    commandOutputSample: 'TenantId                             IsMfaAccepted\n--------                             -------------\n5555dddd-0000-4000-8000-000000001021 True',
    triageSteps: [
      'Identify the external `tenantId` and verify partner relationship with business stakeholders.',
      'Check whether inbound MFA, compliant device, or auto-redemption flags changed.',
      'Audit guest sign-ins originating from that partner tenant GUID.',
      'Revert unapproved trust settings to force local MFA enforcement.'
    ],
    verificationChecklist: [
      'Default cross-tenant policy does not trust arbitrary external MFA claims.',
      'Partner exceptions match approved legal/vendor agreements.',
      'B2B guest activity audited for any impacted resources.'
    ],
    pitfalls: [
      'Remember that trusting an external tenant’s MFA also depends on how strictly that partner protects its own users and admins.'
    ],
    faqs: [
      { q: 'Should inbound MFA trust be enabled in Default settings?', a: 'No; scope inbound trust strictly to verified individual partner tenants.' },
      { q: 'Does cross-tenant sync differ from standard B2B collaboration?', a: 'Yes; cross-tenant sync automates lifecycle provisioning and warrants separate governance.' },
      { q: 'Which roles edit cross-tenant access settings?', a: 'Security Administrators and Global Administrators.' }
    ]
  },
  {
    slug: 'update-authentication-strengths-downgrade',
    layoutVariant: 'hunting',
    seoTitle: 'Update Authentication Strengths Downgrade',
    title: 'Hunting Authentication Strengths Downgrades in Entra Audit Logs',
    description: 'Detect weakened MFA methods inside Entra ID authentication strength policies to preserve phishing-resistant enforcement baselines.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Update authentication strengths Entra',
    mitreId: 'TA0006 / T1556',
    relatedRules: ['AV-004', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-19',
    directAnswer: 'Authentication strengths specify exactly which MFA factors satisfy a Conditional Access policy, such as FIDO2 or certificate-based phishing-resistant methods. Monitoring edits to custom authentication strength definitions detects silent downgrades—like appending SMS or legacy push approvals—without visibly altering the Conditional Access policies that reference them.',
    intro: [
      'Organizations adopting phishing-resistant MFA reference custom Authentication Strengths inside Conditional Access policies for admins and sensitive apps. Weakening the underlying strength definition lowers assurance everywhere it is linked.',
      'Because the Conditional Access policy name stays unchanged, auditing strength policy updates directly is essential.'
    ],
    deepDive: [
      'Compare `allowedCombinations` before and after edits. Adding non-phishing-resistant methods such as `sms`, `voice`, or `temporaryAccessPass` onto a privileged strength profile warrants immediate review.'
    ],
    scenario: [
      'A SOC rule flagged an edit to `Admin-Phishing-Resistant` adding `sms` inside `allowedCombinations`, executed by `auth.admin@contoso-demo.invalid` from `198.51.100.209`. Removing the weaker fallback preserved strict hardware-key requirements for privileged roles.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Auth strength policy update', 'Authentication strength policy modified'],
      ['allowedCombinations', 'Permitted MFA method list', 'SMS, voice, or legacy push appended'],
      ['displayName', 'Strength policy name', 'Referenced by Tier-0 admin CA policies'],
      ['initiatedBy', 'Actor editing auth strength', 'Unexpected admin IP or missing ticket'],
      ['dependent CA policies', 'Policies enforcing this strength', 'Inherited downgrade silently']
    ],
    comparisonTitle: 'Phishing-Resistant Strength vs. Downgraded Combination',
    comparisonHeaders: ['Factor Tier', 'Strong Baseline', 'Weakened Addition'],
    comparisonRows: [
      ['Allowed Methods', 'FIDO2, WHfB, Certificate-based MFA', 'Adds SMS, Voice, or One-Way OTP'],
      ['Target Users', 'Privileged admins & finance leads', 'Bypass opportunity on Tier-0 logins'],
      ['Visibility', 'No CA policy change logged', 'Caught via auth strength audit log']
    ],
    jsonTitle: 'Sample Authentication Strength Downgrade Event',
    jsonSample: '{\n  "id": "dir-audit-1022",\n  "activityDateTime": "2026-12-16T21:10:02Z",\n  "activityDisplayName": "Update authentication strength policy",\n  "category": "Policy",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "auth.admin@contoso-demo.invalid", "ipAddress": "198.51.100.209" } },\n  "targetResources": [{ "type": "Policy", "displayName": "Admin-Phishing-Resistant", "modifiedProperties": [{ "displayName": "AllowedCombinations", "oldValue": "[fido2,x509CertificateMultiFactor]", "newValue": "[fido2,x509CertificateMultiFactor,sms]" }] }]\n}',
    jsonWalkthrough: [
      'Appending `sms` to `Admin-Phishing-Resistant` downgrades every linked policy without touching Conditional Access objects directly.'
    ],
    commandTitle: 'Audit Custom Authentication Strengths via Graph',
    commandSample: 'AuditLogs\n| where OperationName has "authentication strength"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources\n\nGet-MgPolicyAuthenticationStrengthPolicy | Select-Object DisplayName, AllowedCombinations',
    commandOutputTitle: 'Sample Auth Strength Audit Output',
    commandOutputSample: 'DisplayName               AllowedCombinations\n-----------               -------------------\nAdmin-Phishing-Resistant  fido2, x509CertificateMultiFactor, sms',
    triageSteps: [
      'Inspect `oldValue` vs `newValue` for `AllowedCombinations` changes.',
      'List all Conditional Access policies referencing the modified strength profile.',
      'Review recent admin sign-ins for weaker authentication methods used post-edit.',
      'Remove unapproved fallback methods and use time-bound TAP only under strict approval.'
    ],
    verificationChecklist: [
      'Admin authentication strength contains only phishing-resistant methods.',
      'Dependent CA policies verified intact and enabled.',
      'No privileged sign-ins used downgraded factors during exposure.'
    ],
    pitfalls: [
      'Temporary emergency access requests often prompt teams to weaken shared policies; prefer narrowly scoped, documented exception processes instead.'
    ],
    faqs: [
      { q: 'Can built-in Entra auth strengths be modified?', a: 'No; Microsoft built-in strengths are read-only, while custom strengths can be edited.' },
      { q: 'Does adding SMS weaken FIDO2-only enforcement?', a: 'Yes, users can choose the weakest allowed method inside the policy.' },
      { q: 'Which AuditVane rule relates to MFA posture?', a: 'Rules AV-004 and AV-006 track security info changes and CA sign-in anomalies.' }
    ]
  },
  {
    slug: 'add-identity-provider-federation-backdoor',
    layoutVariant: 'playbook',
    seoTitle: 'Add Identity Provider Federation Backdoor',
    title: 'Detecting Add Identity Provider Federation Changes in Entra Logs',
    description: 'Monitor Entra ID Add identity provider events to identify unauthorized SAML or WS-Fed trust relationships and external IdP additions.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Add identity provider Entra audit log',
    mitreId: 'TA0003 / T1484',
    relatedRules: ['AV-006', 'AV-011'],
    readTime: '8 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'The "Add identity provider" event fires when an external SAML, WS-Fed, or social identity provider trust is configured inside Microsoft Entra ID. Because federated trust delegates identity assertions to an external issuer, unapproved IdP additions demand urgent review of issuer URIs, signing certificates, and authorizing administrators.',
    intro: [
      'Federation lets Entra ID accept authentication tokens signed by an external Identity Provider. While useful for mergers, partner portals, or hybrid SSO, every new trust boundary expands authentication surface area.',
      'Because production IdP additions happen rarely, any `Add identity provider` event should trigger immediate verification.'
    ],
    deepDive: [
      'Verify `issuerUri`, `passiveSignInUri`, and signing certificate ownership. Unexpected external domains or self-signed certificates attached to newly added IdPs represent critical anomalies requiring immediate escalation.'
    ],
    scenario: [
      'During directory monitoring, `Add identity provider` registered an external SAML IdP pointing to `sso.example-partner.invalid` initiated by `fed.admin@contoso-demo.invalid` from `192.0.2.241`. Because no merger ticket existed, IAM disabled the trust pending full account investigation.'
    ],
    fieldTable: [
      ['activityDisplayName', 'External IdP creation event', 'Add identity provider outside project plan'],
      ['issuerUri', 'Asserting IdP unique identifier', 'Unknown external domain or lookalike host'],
      ['passiveSignInUri', 'Federation redirect endpoint', 'Non-corporate SSO login endpoint'],
      ['signingCertificate', 'Token signature verification key', 'Unverified external certificate thumbprint'],
      ['initiatedBy', 'Admin configuring federation', 'Privileged account with unusual sign-in']
    ],
    comparisonTitle: 'Planned Federation Onboarding vs. Unapproved IdP Trust',
    comparisonHeaders: ['Check', 'Approved Merger / Partner IdP', 'Unauthorized IdP Addition'],
    comparisonRows: [
      ['Issuer Domain', 'Verified legal partner domain', 'Unfamiliar external host'],
      ['Change Governance', 'Architecture & security review complete', 'No project or change approval'],
      ['Certificate Source', 'Trusted vendor metadata exchange', 'Unverified standalone certificate']
    ],
    jsonTitle: 'Sample Add Identity Provider Audit Payload',
    jsonSample: '{\n  "id": "dir-audit-1023",\n  "activityDateTime": "2026-12-17T07:55:14Z",\n  "activityDisplayName": "Add identity provider",\n  "category": "DirectoryManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "fed.admin@contoso-demo.invalid", "ipAddress": "192.0.2.241" } },\n  "targetResources": [{ "type": "IdentityProvider", "displayName": "Partner-SAML-IdP", "modifiedProperties": [{ "displayName": "IssuerUri", "newValue": "https://sso.example-partner.invalid/saml" }] }]\n}',
    jsonWalkthrough: [
      'Validate the `IssuerUri` host and paired signing certificate before allowing any sign-in flows through the new IdP.'
    ],
    commandTitle: 'Audit Configured Identity Providers via Graph',
    commandSample: 'AuditLogs\n| where OperationName has "identity provider" or OperationName has "federation"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources\n\nGet-MgIdentityProvider | Select-Object DisplayName, Id',
    commandOutputTitle: 'Sample IdP Check Output',
    commandOutputSample: 'DisplayName       Id\n-----------       --\nPartner-SAML-IdP  saml-idp-1023',
    triageSteps: [
      'Validate `Add identity provider` immediately with IAM and security architecture teams.',
      'Confirm `issuerUri`, endpoints, and signing certificates match approved vendor metadata.',
      'Inspect sign-in logs for authentications referencing the newly created IdP.',
      'Remove unapproved trusts and audit the initiating administrator account.'
    ],
    verificationChecklist: [
      'Only approved identity providers remain configured in Entra ID.',
      'Initiating Global/External IdP Admin session confirmed legitimate.',
      'Real-time SIEM alert enabled for all federation and IdP updates.'
    ],
    pitfalls: [
      'Social and External ID customer-facing IdPs also generate identity provider events; separate workforce tenant alerts from consumer B2C/External ID projects.'
    ],
    faqs: [
      { q: 'Who can add an identity provider in Entra ID?', a: 'Global Administrators and External Identity Provider Administrators.' },
      { q: 'Does Entra enforce MFA on federated logins?', a: 'MFA enforcement depends on Conditional Access policies and whether inbound MFA claims are trusted.' },
      { q: 'Why verify signing certificate metadata closely?', a: 'The signing certificate establishes complete cryptographic trust for assertions from that issuer.' }
    ]
  },
  {
    slug: 'verify-domain-entra-audit-log-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Verify Domain Entra Audit Log Forensics',
    title: 'Verify Domain Audit Log Forensics in Microsoft Entra ID',
    description: 'Investigate Entra ID Verify domain and Add domain events to monitor tenant domain additions, DNS proofs, and federation readiness.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Verify domain Entra audit log',
    mitreId: 'TA0003 / T1484',
    relatedRules: ['AV-011', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-18',
    updated: '2026-12-20',
    directAnswer: 'The "Verify domain" audit event confirms DNS ownership proof was completed for a custom domain added to Microsoft Entra ID. Reviewing newly verified domains alongside Add domain and authentication-type changes prevents unauthorized external domains from entering tenant identity namespaces, email routing, or federated SSO trust configurations.',
    intro: [
      'Custom domains anchor employee sign-ins, Exchange Online mail routing, and federation boundaries. Tracking `Verify domain` confirms exactly which domain names become active inside your tenant.',
      'Because corporate domains change rarely, unexpected additions warrant immediate DNS and administrative validation.'
    ],
    deepDive: [
      'Check `authenticationType` (Managed vs. Federated), DNS ownership records, and whether newly verified domains become default domains or receive assigned Exchange/federation configurations shortly after verification.'
    ],
    scenario: [
      'A SOC monitor caught `Verify domain` confirming `corp-mail-alias.example` initiated by `domain.admin@contoso-demo.invalid` from `203.0.113.221`. Because brand management had not requested the domain, IT checked registrar logs and quarantined the change pending investigation.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Domain DNS ownership verified', 'Verify domain for unrecognized zone'],
      ['targetResources.displayName', 'Verified domain FQDN', 'Lookalike or unapproved brand domain'],
      ['AuthenticationType', 'Managed or Federated mode', 'Immediately switched to Federated'],
      ['IsDefault / IsInitial', 'Default tenant domain flags', 'Unexpected default domain change'],
      ['initiatedBy', 'Admin proving DNS record', 'Unexpected account or source IP']
    ],
    comparisonTitle: 'Authorized Domain Addition vs. Unexpected Verification',
    comparisonHeaders: ['Factor', 'Approved Domain Onboarding', 'Suspicious Verification'],
    comparisonRows: [
      ['Registrar Record', 'Corporate DNS ticket exists', 'Unapproved domain ownership'],
      ['Post-Verify Action', 'Assigned to planned mail/UPN scope', 'Rapid federation or mail-routing edit'],
      ['Actor', 'Authorized Domain Name Admin', 'Anomalous session or off-hours IP']
    ],
    jsonTitle: 'Sample Verify Domain Entra Audit Event',
    jsonSample: '{\n  "id": "dir-audit-1024",\n  "activityDateTime": "2026-12-18T12:04:50Z",\n  "activityDisplayName": "Verify domain",\n  "category": "DirectoryManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "domain.admin@contoso-demo.invalid", "ipAddress": "203.0.113.221" } },\n  "targetResources": [{ "type": "Domain", "displayName": "corp-mail-alias.example", "modifiedProperties": [{ "displayName": "AuthenticationType", "newValue": "Managed" }] }]\n}',
    jsonWalkthrough: [
      'Correlate this `Verify domain` timestamp forward to verify whether `Set domain authentication` or Exchange accepted-domain changes follow.'
    ],
    commandTitle: 'Audit Verified Domains in Entra via Graph',
    commandSample: 'AuditLogs\n| where OperationName in ("Add unverified domain", "Verify domain")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources\n\nGet-MgDomain | Select-Object Id, IsVerified, IsDefault, AuthenticationType',
    commandOutputTitle: 'Sample Domain Inventory Output',
    commandOutputSample: 'Id                       IsVerified IsDefault AuthenticationType\n--                       ---------- --------- ------------------\ncontoso-demo.invalid     True       True      Managed\ncorp-mail-alias.example  True       False     Managed',
    triageSteps: [
      'Cross-check the verified FQDN against corporate registrar and legal domain inventories.',
      'Validate the initiating Domain Name or Global Administrator session.',
      'Monitor for follow-on `Set domain authentication` or new accepted domain edits.',
      'Remove unauthorized domains once verified unused across tenant objects.'
    ],
    verificationChecklist: [
      'Tenant domain list matches approved corporate domains only.',
      'No unapproved users or mailboxes provisioned under the new domain.',
      'DNS registrar access audited for unauthorized TXT records.'
    ],
    pitfalls: [
      'Deleting a custom domain requires removing all dependent UPNs, groups, and aliases first; preserve audit logs before cleanup.'
    ],
    faqs: [
      { q: 'Which Entra role allows verifying domains?', a: 'Domain Name Administrators and Global Administrators.' },
      { q: 'Does verifying a domain change mail routing automatically?', a: 'No; MX and Exchange Online routing require separate DNS and accepted-domain updates.' },
      { q: 'Why alert on Add unverified domain too?', a: 'Early visibility catches domain onboarding before DNS verification completes.' }
    ]
  },
  {
    slug: 'set-domain-authentication-saml-downgrade',
    layoutVariant: 'hunting',
    seoTitle: 'Set Domain Authentication SAML Downgrade',
    title: 'Detecting Set Domain Authentication Changes in Entra Audit Logs',
    description: 'Alert on Set domain authentication events in Entra ID to spot unexpected Managed-to-Federated transitions and SSO issuer edits.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Set domain authentication Entra',
    mitreId: 'TA0003 / T1484',
    relatedRules: ['AV-006', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'The "Set domain authentication" audit event fires when a verified Entra domain transitions between Managed and Federated authentication or updates its federation metadata. Because switching authentication type alters how every user in that domain proves identity, unapproved transitions require immediate verification against approved IAM architecture changes.',
    intro: [
      'Changing a domain from Managed cloud authentication to Federated delegates sign-in verification to an external SAML or WS-Fed issuer. Conversely, unexpected flips from Federated to Managed alter hybrid authentication paths.',
      'Both transitions belong inside Tier-0 alerting rules due to their tenant-wide authentication impact.'
    ],
    deepDive: [
      'Review `AuthenticationType` changes along with paired `Set federation settings on domain` events covering issuer URIs and signing certificates. Confirm that break-glass cloud-only accounts remain unaffected under the `.onmicrosoft.com` fallback domain.'
    ],
    scenario: [
      'SOC alerting flagged `Set domain authentication` flipping `subsidiary.contoso-demo.invalid` from `Managed` to `Federated` via `iam.lead@contoso-demo.invalid` from `198.51.100.244`. Immediate escalation halted the change and confirmed no unapproved federation endpoint became trusted.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Domain auth mode transition', 'Set domain authentication'],
      ['AuthenticationType (old -> new)', 'Managed vs. Federated switch', 'Unexpected flip to Federated'],
      ['targetResources.displayName', 'Impacted custom domain', 'Primary employee sign-in domain'],
      ['IssuerUri / SigningCert', 'Associated federation settings', 'Unrecognized external issuer metadata'],
      ['initiatedBy', 'Privileged admin actor', 'Anomalous sign-in or missing ticket']
    ],
    comparisonTitle: 'Managed Authentication vs. Federated Authentication',
    comparisonHeaders: ['Dimension', 'Managed (Entra Native)', 'Federated (External IdP)'],
    comparisonRows: [
      ['Token Issuer', 'Microsoft Entra ID directly', 'External SAML / WS-Fed IdP'],
      ['Trust Dependency', 'Entra MFA & CA policies', 'Depends on external IdP signing keys'],
      ['Audit Priority', 'Baseline expected state', 'Alert on every transition & cert edit']
    ],
    jsonTitle: 'Sample Set Domain Authentication Audit JSON',
    jsonSample: '{\n  "id": "dir-audit-1025",\n  "activityDateTime": "2026-12-19T14:50:18Z",\n  "activityDisplayName": "Set domain authentication",\n  "category": "DirectoryManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "iam.lead@contoso-demo.invalid", "ipAddress": "198.51.100.244" } },\n  "targetResources": [{ "type": "Domain", "displayName": "subsidiary.contoso-demo.invalid", "modifiedProperties": [{ "displayName": "AuthenticationType", "oldValue": "[Managed]", "newValue": "[Federated]" }] }]\n}',
    jsonWalkthrough: [
      'A `Managed` to `Federated` transition immediately redirects authentication trust for every UPN under that domain.'
    ],
    commandTitle: 'Audit Domain Authentication Transitions in KQL',
    commandSample: 'AuditLogs\n| where OperationName in ("Set domain authentication", "Set federation settings on domain")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources\n\nGet-MgDomain | Select-Object Id, AuthenticationType',
    commandOutputTitle: 'Sample Domain Auth State Output',
    commandOutputSample: 'Id                               AuthenticationType\n--                               ------------------\ncontoso-demo.invalid             Managed\nsubsidiary.contoso-demo.invalid  Federated',
    triageSteps: [
      'Treat any unexpected `Set domain authentication` event as a Tier-0 incident.',
      'Correlate with `Set federation settings on domain` to inspect issuer URIs and certificates.',
      'Validate the initiating administrator’s session via Entra sign-in risk telemetry.',
      'Revert unauthorized federation settings back to Managed mode and confirm break-glass access.'
    ],
    verificationChecklist: [
      'Domain authentication mode matches documented identity architecture.',
      'Trusted signing certificates validated against corporate PKI records.',
      'Sign-in logs audited across the federation transition window.'
    ],
    pitfalls: [
      'Keep emergency break-glass accounts on the initial `.onmicrosoft.com` managed domain so federation outages or tampering never lock out recovery admins.'
    ],
    faqs: [
      { q: 'Does Entra recommend Managed authentication where possible?', a: 'Yes, Microsoft generally favors cloud-managed auth with PHS/PTA unless specific external IdP requirements exist.' },
      { q: 'Why alert on Federated-to-Managed changes too?', a: 'Unexpected reversion can signal outage causes or unapproved administrative modifications.' },
      { q: 'Which roles can run Set domain authentication?', a: 'Global Administrators and Hybrid Identity Administrators (with domain privileges).' }
    ]
  }
];

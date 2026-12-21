export const PILLAR_10_A = [
  {
    slug: 'auditvane-rule-av-001-stealth-inboxrule',
    layoutVariant: 'playbook',
    seoTitle: 'AuditVane Rule AV-001: Stealth InboxRule Guide',
    title: 'AuditVane Rule AV-001 Deep Dive: Stealth and Forwarding InboxRule Detection',
    description: 'Deep dive into AuditVane rule AV-001 covering New-InboxRule, Set-InboxRule, and UpdateInboxRules stealth hiding and forwarding patterns in M365 logs.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'AuditVane rule AV-001 InboxRule',
    mitreId: 'T1114',
    relatedRules: ['AV-001', 'AV-008', 'AV-007'],
    readTime: '7 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'AuditVane rule AV-001 flags Exchange inbox rule changes when operations include New-InboxRule, Set-InboxRule, or UpdateInboxRules alongside hiding or diversion keywords in flattened AuditData. Analysts triage Critical alerts by checking Parameters for stealth destination folders, read-marking, deletion, or external forwarding before inspecting mailbox items, removing unauthorized rules, and revoking active Entra ID refresh tokens.',
    intro: [
      'Rule AV-001 targets post-compromise mailbox persistence and concealment under the Collection tactic (T1114). In Exchange Online audits, attackers routinely suppress replies and security notices using inbox rules.',
      'AuditVane evaluates normalized operations containing inboxrule or exact updateinboxrules matches against flattened parameter values so analysts spot concealment rules without running PowerShell.'
    ],
    deepDive: [
      'In engine.js, AV-001 inspects the serialized record blob for DeleteMessage, MarkAsRead, MoveToFolder, ForwardTo, RedirectTo, ForwardAsAttachmentTo, RSS Feeds, Conversation History, Deleted Items, or Junk tokens. That broad match catches both Exchange admin cmdlets and web client updates.'
    ],
    scenario: [
      'A compromised finance mailbox (ap.lead@contoso-demo.invalid) shows an UpdateInboxRules event from 198.51.100.24 moving replies mentioning invoice to RSS Feeds with MarkAsRead enabled. AV-001 raises a Critical alert, letting responders preserve diverted vendor threads before stripping the rule and revoking sessions.'
    ],
    fieldTable: [
      ['Operation', 'Exchange rule creation or update action', 'New-InboxRule, Set-InboxRule, UpdateInboxRules'],
      ['AuditData.Parameters.MoveToFolder', 'Destination folder for matching mail', 'RSS Feeds, Conversation History, Deleted Items'],
      ['AuditData.Parameters.MarkAsRead', 'Clears unread indicator on arrival', 'True paired with finance keywords'],
      ['AuditData.Parameters.ForwardTo', 'External copy target address', 'Unapproved external domain recipient'],
      ['AuditData.ClientIP', 'Originating client address and port', 'Unexpected external IP like 198.51.100.24']
    ],
    comparisonTitle: 'Baseline vs. AV-001 Triggered InboxRule Events',
    comparisonHeaders: ['Attribute', 'Benign User Rule', 'AV-001 Suspicious Match'],
    comparisonRows: [
      ['Folder Target', 'Custom project or team folder', 'RSS Feeds, Junk, or Deleted Items'],
      ['Rule Actions', 'Sort into labeled folder only', 'MarkAsRead, DeleteMessage, or external forward'],
      ['Source IP', 'Known corporate or ISP egress', 'Anomalous hosting IP or unfamiliar region']
    ],
    jsonTitle: 'Illustrative AV-001 AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-06T09:14:22Z",\n  "Operation": "New-InboxRule",\n  "UserId": "ap.lead@contoso-demo.invalid",\n  "ClientIP": "198.51.100.24:49152",\n  "Parameters": [\n    { "Name": "Name", "Value": ".." },\n    { "Name": "MoveToFolder", "Value": "RSS Feeds" },\n    { "Name": "MarkAsRead", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'Flattening promotes Parameters entries into dotted keys so AV-001 checks operation and action values together without requiring manual JSON parsing.'
    ],
    commandTitle: 'Defensive KQL & PowerShell Check for AV-001',
    commandSample: 'OfficeActivity\n| where Operation in ("New-InboxRule","Set-InboxRule","UpdateInboxRules")\n| project TimeGenerated, UserId, ClientIP, Parameters',
    commandOutputTitle: 'Sample KQL Result Summary',
    commandOutputSample: 'TimeGenerated         UserId                       ClientIP        Parameters\n2026-12-06T09:14:22Z  ap.lead@contoso-demo.invalid 198.51.100.24   MoveToFolder=RSS Feeds;MarkAsRead=True',
    triageSteps: [
      'Filter AuditVane findings to AV-001 and sort affected rows chronologically.',
      'Run Get-InboxRule -Mailbox <UPN> -IncludeHidden to reveal hidden client rules.',
      'Preserve intercepted emails in target folders before executing Remove-InboxRule.',
      'Revoke user refresh tokens via Revoke-MgUserSignInSession and review AV-008 forwarding.'
    ],
    verificationChecklist: [
      'Hidden and visible inbox rules return zero unauthorized entries.',
      'Messages moved into neglected folders are reviewed and restored.',
      'Active user sessions are revoked and credentials rotated.'
    ],
    pitfalls: [
      'Standard Outlook views omit hidden MAPI rules; deleting a rule alone neither restores diverted emails nor invalidates stolen session tokens.'
    ],
    faqs: [
      { q: 'Which operations trigger rule AV-001?', a: 'Any operation containing inboxrule or matching updateinboxrules when stealth or forwarding terms appear in the record.' },
      { q: 'Does AV-001 generate false positives on newsletter rules?', a: 'Yes, legitimate MoveToFolder or MarkAsRead rules match; check sender IP, rule name, and target folder to dismiss benign alerts.' },
      { q: 'Which MITRE tactic aligns with AV-001?', a: 'AV-001 primarily maps to Collection (T1114) and often co-occurs with Defense Evasion or Persistence.' }
    ]
  },
  {
    slug: 'auditvane-rule-av-002-legacy-auth-tuning',
    layoutVariant: 'reference',
    seoTitle: 'AuditVane Rule AV-002: Legacy Auth Tuning',
    title: 'AuditVane Rule AV-002 Reference: Tuning Legacy Authentication Sign-In Alerts',
    description: 'Tune AuditVane rule AV-002 for IMAP4, POP3, Authenticated SMTP, and Exchange ActiveSync sign-ins that bypass interactive MFA prompts in Entra ID logs.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'AuditVane rule AV-002 legacy auth',
    mitreId: 'T1078',
    relatedRules: ['AV-002', 'AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'AuditVane rule AV-002 triggers Critical alerts when Entra ID or M365 logs show legacy client apps such as IMAP4, POP3, SMTP, Authenticated SMTP, Exchange ActiveSync, or Other clients, or matching legacy user-agent hints. Because these protocols bypass interactive MFA, responders separate authorized scanner mailboxes from unauthorized access, block legacy protocols via Conditional Access, and rotate exposed credentials.',
    intro: [
      'Legacy mail protocols remain a reliable Initial Access and Collection path under Valid Accounts (T1078) whenever tenants leave basic authentication enabled on exceptions or service mailboxes.',
      'AV-002 highlights every legacy client authentication attempt so defenders can rapidly verify whether an app is approved or an unauthorized sign-in.'
    ],
    deepDive: [
      'In engine.js, AV-002 checks normalized clientAppUsed values against six exact legacy strings and scans userAgent strings for imap, pop3, smtpauth, or legacyauth indicators.'
    ],
    scenario: [
      'An Entra sign-in export for payroll@contoso-demo.invalid records an IMAP4 access attempt from 203.0.113.17. AV-002 surfaces the record immediately, enabling the SOC to verify no authorized migration runs for that mailbox and enforce protocol disablement.'
    ],
    fieldTable: [
      ['clientAppUsed', 'Entra client protocol label', 'IMAP4, POP3, Authenticated SMTP, Other clients'],
      ['userAgent', 'Client software identifier string', 'Contains imap, pop3, smtpauth, or legacyauth'],
      ['ipAddress', 'Source address of auth attempt', 'External address such as 203.0.113.17'],
      ['status.errorCode', 'Entra sign-in outcome value', '0 indicates success without interactive MFA'],
      ['conditionalAccessStatus', 'Policy enforcement status', 'notApplied or failure on legacy flow']
    ],
    comparisonTitle: 'Approved Relay Exception vs. Unauthorized Legacy Sign-In',
    comparisonHeaders: ['Signal', 'Approved Device/Service', 'AV-002 Risky Event'],
    comparisonRows: [
      ['Account Scope', 'Dedicated service mailbox', 'Interactive employee or executive account'],
      ['Source IP', 'Static corporate egress IP', 'Unknown external or dispersed address'],
      ['Protocol', 'Documented SMTP relay exception', 'Unexpected IMAP4 or POP3 sync']
    ],
    jsonTitle: 'Illustrative AV-002 Sign-In Record',
    jsonSample: '{\n  "createdDateTime": "2026-12-06T11:02:10Z",\n  "userPrincipalName": "payroll@contoso-demo.invalid",\n  "clientAppUsed": "IMAP4",\n  "ipAddress": "203.0.113.17",\n  "conditionalAccessStatus": "notApplied",\n  "status": { "errorCode": 0 }\n}',
    jsonWalkthrough: [
      'ClientAppUsed matches IMAP4 directly, triggering AV-002 regardless of whether userAgent names a specific mail library.'
    ],
    commandTitle: 'Legacy Auth Hunting KQL Query',
    commandSample: 'SigninLogs\n| where ClientAppUsed in ("IMAP4","POP3","SMTP","Authenticated SMTP","Exchange ActiveSync","Other clients")',
    commandOutputTitle: 'Sample SigninLogs Output',
    commandOutputSample: 'UserPrincipalName             ClientAppUsed  IPAddress     ConditionalAccessStatus\npayroll@contoso-demo.invalid  IMAP4          203.0.113.17  notApplied',
    triageSteps: [
      'Review AV-002 matches and filter for successful outcomes before failed attempts.',
      'Cross-check affected UPNs against approved SMTP relay and scanner inventories.',
      'Disable unneeded protocols using Set-CASMailbox and tenant Conditional Access.',
      'Reset passwords and inspect mailbox activity for accounts with unexpected legacy success.'
    ],
    verificationChecklist: [
      'Unauthorized legacy client apps show blocked status under Conditional Access.',
      'Unused legacy protocols are disabled on affected mailboxes.',
      'Compromised passwords are reset and sessions invalidated.'
    ],
    pitfalls: [
      'Do not suppress Other clients blindly; automated scripts and outdated mail clients often report under that bucket while bypassing modern interactive checks.'
    ],
    faqs: [
      { q: 'Why is AV-002 rated Critical severity?', a: 'Legacy protocols generally bypass modern interactive MFA, allowing password-only mailbox access when unblocked.' },
      { q: 'How do defenders tune AV-002 noise?', a: 'Separate known corporate scanner IPs and blocked Conditional Access events from successful external logins.' },
      { q: 'Does Exchange ActiveSync trigger AV-002?', a: 'Yes, Exchange ActiveSync is included among the six clientAppUsed values checked by engine.js.' }
    ]
  },
  {
    slug: 'auditvane-rule-av-003-scripted-user-agent',
    layoutVariant: 'walkthrough',
    seoTitle: 'AuditVane Rule AV-003: Scripted User-Agent',
    title: 'AuditVane Rule AV-003 Walkthrough: Analyzing Programmatic User-Agent Hits',
    description: 'Walk through AuditVane rule AV-003 to triage python-requests, axios, curl, Go-http-client, PostmanRuntime, PowerShell, and spoofed browser user-agents.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'AuditVane rule AV-003 User-Agent',
    mitreId: 'T1550',
    relatedRules: ['AV-003', 'AV-009', 'AV-006'],
    readTime: '7 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'AuditVane rule AV-003 raises Critical alerts when sign-in or audit records display programmatic user-agents such as python-requests, axios, node-fetch, go-http-client, curl, boto3, PostmanRuntime, PowerShell, or legacy browser spoofs. Because interactive users rarely trigger HTTP libraries directly against Microsoft 365 APIs, responders verify approved automation identities first, then revoke sessions and pivot on source IPs.',
    intro: [
      'Under Defense Evasion and Lateral Movement (T1550), replayed session artifacts frequently appear alongside scripting libraries rather than standard desktop browsers.',
      'Rule AV-003 isolates non-browser HTTP fingerprints inside Entra ID and Purview logs so analysts immediately spot automated access.'
    ],
    deepDive: [
      'The regex in engine.js checks userAgent for python-requests, python/, axios/, node-fetch, go-http-client, curl/, boto3, postmanruntime, powershell, edge/18., and msie strings without requiring external threat feeds.'
    ],
    scenario: [
      'A walkthrough of logs for sales.vp@contoso-demo.invalid reveals an interactive browser login followed four minutes later by axios requests from 192.0.2.88. AV-003 flags the automated session, linking it to rapid mail access and triggering containment.'
    ],
    fieldTable: [
      ['userAgent', 'HTTP client signature in log event', 'python-requests, axios/, curl/, go-http-client'],
      ['ipAddress', 'Source IP sending scripted requests', 'Mismatch vs. interactive login IP'],
      ['appDisplayName', 'Target cloud application accessed', 'Microsoft Graph or Exchange Online'],
      ['correlationId', 'Request tracking identifier', 'Groups related automated API calls'],
      ['userPrincipalName', 'Identity executing the session', 'Non-service human user account']
    ],
    comparisonTitle: 'Authorized Automation vs. Suspicious AV-003 User-Agent',
    comparisonHeaders: ['Context', 'Approved Script/Tool', 'Suspicious Session Replay'],
    comparisonRows: [
      ['Identity Type', 'Managed identity or service principal', 'Interactive employee mailbox account'],
      ['IP Origin', 'Build runner or static automation egress', 'Residential proxy or cloud VPS IP'],
      ['Timing', 'Scheduled job window', 'Immediately after phishing or login anomaly']
    ],
    jsonTitle: 'Illustrative AV-003 User-Agent Event',
    jsonSample: '{\n  "createdDateTime": "2026-12-07T14:22:05Z",\n  "userPrincipalName": "sales.vp@contoso-demo.invalid",\n  "ipAddress": "192.0.2.88",\n  "userAgent": "axios/1.7.7",\n  "appDisplayName": "Office 365 Exchange Online"\n}',
    jsonWalkthrough: [
      'The axios/ token triggers AV-003 immediately, highlighting automated tooling operating under a human executive identity.'
    ],
    commandTitle: 'Scripted User-Agent KQL Query',
    commandSample: 'SigninLogs\n| where UserAgent has_any ("python","axios","curl","go-http","node-fetch","postman","powershell")',
    commandOutputTitle: 'Sample KQL Match Summary',
    commandOutputSample: 'UserPrincipalName               IPAddress    UserAgent\nsales.vp@contoso-demo.invalid   192.0.2.88   axios/1.7.7',
    triageSteps: [
      'Isolate AV-003 alerts and separate admin PowerShell tasks from unknown employee activity.',
      'Compare source IP and timestamp against preceding interactive sign-ins (AV-009).',
      'Revoke refresh tokens for unverified sessions tied to scripted user-agents.',
      'Inspect mailbox rules and SharePoint downloads performed from the same IP.'
    ],
    verificationChecklist: [
      'Approved admin scripts are documented with known egress IPs.',
      'Unverified scripted sessions are revoked across all cloud apps.',
      'Source IPs are checked across other tenant accounts.'
    ],
    pitfalls: [
      'User-agent strings are client-controlled; absence of an AV-003 hit never rules out automated replay when a client spoofs a current browser header.'
    ],
    faqs: [
      { q: 'Does AV-003 detect legacy browser strings?', a: 'Yes, engine.js includes patterns for edge/18. and msie identifiers alongside scripting libraries.' },
      { q: 'Why do admin PowerShell sessions trigger AV-003?', a: 'PowerShell matches the pattern intentionally; analysts validate whether the user and source IP belong to IT operations.' },
      { q: 'What should responders do after confirming an unwanted AV-003 hit?', a: 'Revoke active sessions immediately, reset credentials if needed, and audit downstream access from that IP.' }
    ]
  },
  {
    slug: 'auditvane-rule-av-004-rogue-mfa-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'AuditVane Rule AV-004: Rogue MFA Forensics',
    title: 'AuditVane Rule AV-004 Hunting Guide: Unauthorized MFA and Security Info Changes',
    description: 'Hunt unauthorized MFA registrations, deletions, and StrongAuthentication updates in Entra ID audit logs using AuditVane detection rule AV-004.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'AuditVane rule AV-004 MFA change',
    mitreId: 'T1098',
    relatedRules: ['AV-004', 'AV-011', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'AuditVane rule AV-004 flags Critical Persistence events whenever Entra ID logs record user or admin registration, modification, or deletion of security info or authentication methods. Attackers add rogue devices after initial access to maintain entry after password resets. Analysts correlate AV-004 alerts with originating IPs, confirm changes out-of-band with employees, and remove unverified methods promptly.',
    intro: [
      'Adding a second authenticator app, phone number, or passkey gives an intruder durable Account Manipulation persistence (T1098) inside Entra ID.',
      'AV-004 scans audit operations and serialized payloads for security info and authentication method changes so teams can validate MFA enrollment spikes quickly.'
    ],
    deepDive: [
      'In engine.js, AV-004 matches phrases including user registered security info, admin registered security info, user deleted security info, register security info, strongauthenticationmethod, and authentication method across op and record text.'
    ],
    scenario: [
      'A hunt across Entra AuditLogs shows user hr.mgr@contoso-demo.invalid registering a new security info method from 198.51.100.73 three minutes after a risky sign-in. Out-of-band verification confirms the employee did not enroll a device, prompting immediate method removal.'
    ],
    fieldTable: [
      ['OperationName', 'Entra security info audit event', 'User registered or deleted security info'],
      ['initiatedBy.user.userPrincipalName', 'Actor performing the method update', 'Self-service or unexpected admin actor'],
      ['initiatedBy.user.ipAddress', 'Origin IP of enrollment request', 'Unfamiliar address like 198.51.100.73'],
      ['targetResources.userPrincipalName', 'Account whose MFA changed', 'High-value or recently alerted user'],
      ['additionalDetails', 'Method type metadata if present', 'Unexpected phone, app, or FIDO key entry']
    ],
    comparisonTitle: 'Routine MFA Enrollment vs. Rogue AV-004 Persistence',
    comparisonHeaders: ['Factor', 'Routine Onboarding', 'Rogue Method Addition'],
    comparisonRows: [
      ['Ticket Context', 'New hire or device replacement ticket', 'No IT ticket or employee request'],
      ['Network Origin', 'Corporate VPN or familiar ISP', 'Foreign or proxy IP after risk alert'],
      ['Follow-on Activity', 'Normal productivity sign-ins', 'Immediate mailbox rule or privilege change']
    ],
    jsonTitle: 'Illustrative AV-004 AuditLogs Payload',
    jsonSample: '{\n  "activityDateTime": "2026-12-07T16:40:12Z",\n  "operationName": "User registered security info",\n  "initiatedBy": { "user": { "userPrincipalName": "hr.mgr@contoso-demo.invalid", "ipAddress": "198.51.100.73" } },\n  "targetResources": [{ "userPrincipalName": "hr.mgr@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'OperationName matches the AV-004 rule phrase directly, surfacing the actor IP alongside the modified account for rapid out-of-band confirmation.'
    ],
    commandTitle: 'Entra MFA Change Hunting KQL',
    commandSample: 'AuditLogs\n| where OperationName has_any ("security info","StrongAuthentication")\n| project ActivityDateTime, OperationName, InitiatedBy, TargetResources',
    commandOutputTitle: 'Sample AuditLogs Output',
    commandOutputSample: 'ActivityDateTime      OperationName                   Initiator\n2026-12-07T16:40:12Z  User registered security info   hr.mgr@contoso-demo.invalid',
    triageSteps: [
      'Filter AuditVane results to AV-004 and list every modified target UPN.',
      'Check if an approved helpdesk ticket or onboarding batch explains each event.',
      'Confirm enrollment directly with the user over a trusted out-of-band channel.',
      'Delete unverified methods in Entra ID, revoke sessions, and review AV-011 role events.'
    ],
    verificationChecklist: [
      'Every newly registered MFA method is confirmed legitimate by its owner.',
      'Suspicious methods and temporary access passes are deleted.',
      'User sessions are revoked after removing unauthorized methods.'
    ],
    pitfalls: [
      'Self-service password reset flows can legitimately trigger AV-004; verify ticket context and IP before locking out valid employees.'
    ],
    faqs: [
      { q: 'Does AV-004 catch admin-initiated MFA updates?', a: 'Yes, it matches both user and admin registered security info operations.' },
      { q: 'Why verify MFA changes out-of-band?', a: 'Emailing or messaging a compromised account alerts the attacker rather than confirming the real employee.' },
      { q: 'Which rule often precedes AV-004?', a: 'AV-006 high-risk sign-ins or AV-009 IP hopping commonly appear just before unauthorized MFA enrollment.' }
    ]
  },
  {
    slug: 'auditvane-rule-av-005-oauth-consent-triage',
    layoutVariant: 'playbook',
    seoTitle: 'AuditVane Rule AV-005: OAuth Consent Triage',
    title: 'AuditVane Rule AV-005 Playbook: Illicit OAuth Consent and App Role Triage',
    description: 'Triage AuditVane rule AV-005 alerts for OAuth2PermissionGrant, Consent to application, app role assignments, and service principal credentials.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'AuditVane rule AV-005 OAuth consent',
    mitreId: 'T1528',
    relatedRules: ['AV-005', 'AV-007', 'AV-010'],
    readTime: '7 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'AuditVane rule AV-005 detects High-severity OAuth abuse by flagging Consent to application, Add OAuth2PermissionGrant, Add app role assignment, Add service principal credentials, and related application grants. Illicit OAuth grants persist access to mailboxes and files even after password resets. Analysts review requested scopes, publisher verification, and granting actors before revoking grants and disabling untrusted enterprise applications.',
    intro: [
      'Application access token abuse (T1528) bypasses conventional credential resets because delegated and application permissions survive password changes.',
      'Rule AV-005 monitors Entra ID application consent and service principal mutations so responders catch silent API persistence early.'
    ],
    deepDive: [
      'In engine.js, AV-005 matches operation strings containing consent to application, add oauth2permissiongrant, add app role assignment, add service principal credentials, add application, consent, or app role assignment.'
    ],
    scenario: [
      'User ops.user@contoso-demo.invalid approves a third-party PDF viewer requesting Mail.Read and Files.ReadWrite scopes from 203.0.113.52. AV-005 alerts on the OAuth2PermissionGrant, prompting immediate revocation in Enterprise Applications.'
    ],
    fieldTable: [
      ['OperationName', 'Entra OAuth or service principal change', 'Consent to application, Add OAuth2PermissionGrant'],
      ['targetResources.displayName', 'Name of enterprise app or object', 'Unverified or lookalike productivity app'],
      ['modifiedProperties', 'Requested permission scope values', 'Mail.ReadWrite, Files.Read.All, RoleManagement'],
      ['initiatedBy.user.userPrincipalName', 'User or admin granting consent', 'Non-admin user or compromised account'],
      ['result', 'Grant execution status', 'success confirms active token grant']
    ],
    comparisonTitle: 'Verified Enterprise App vs. Illicit AV-005 Grant',
    comparisonHeaders: ['Attribute', 'Approved SaaS App', 'Illicit Consent Grant'],
    comparisonRows: [
      ['Publisher Status', 'Microsoft-verified known vendor', 'Unverified publisher or newly created tenant app'],
      ['Scope Principle', 'Least-privilege basic profile', 'Broad mail, directory, or SharePoint scopes'],
      ['Approval Path', 'IT admin review request', 'Ad-hoc single user consent from external link']
    ],
    jsonTitle: 'Illustrative AV-005 OAuth Consent Payload',
    jsonSample: '{\n  "activityDateTime": "2026-12-08T10:05:44Z",\n  "operationName": "Consent to application",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "ops.user@contoso-demo.invalid", "ipAddress": "203.0.113.52" } },\n  "targetResources": [{ "displayName": "DocSync Reader", "modifiedProperties": [{ "displayName": "ConsentAction.Permissions", "newValue": "Mail.Read Files.Read" }] }]\n}',
    jsonWalkthrough: [
      'ModifiedProperties exposes the delegated scopes attached to the grant, helping defenders prioritize broad mailbox or file access.'
    ],
    commandTitle: 'OAuth Consent Hunting KQL',
    commandSample: 'AuditLogs\n| where OperationName in ("Consent to application","Add OAuth2PermissionGrant","Add app role assignment to service principal","Add service principal credentials")',
    commandOutputTitle: 'Sample KQL Result Summary',
    commandOutputSample: 'OperationName            AppName          Initiator\nConsent to application   DocSync Reader   ops.user@contoso-demo.invalid',
    triageSteps: [
      'Open AV-005 alerts and extract app names, granting actors, and permission scopes.',
      'Check publisher verification and internal procurement approvals for each app.',
      'Revoke suspicious OAuth2PermissionGrants and disable the Enterprise Application.',
      'Audit AV-007 mail access and AV-010 file downloads tied to the grant window.'
    ],
    verificationChecklist: [
      'Unverified apps have active grants revoked and sign-in disabled.',
      'Tenant user consent policy restricts unverified app approvals.',
      'No orphaned secrets remain on suspect service principals.'
    ],
    pitfalls: [
      'Resetting the consenting user password does not invalidate an existing OAuth grant or service principal secret; permissions must be revoked explicitly.'
    ],
    faqs: [
      { q: 'Does AV-005 detect service principal secret additions?', a: 'Yes, Add service principal credentials directly matches the AV-005 operation check.' },
      { q: 'Can standard users trigger AV-005?', a: 'Yes, whenever tenant settings permit user consent to unverified applications.' },
      { q: 'What severity is assigned to AV-005?', a: 'AuditVane classifies AV-005 as High severity requiring permission review.' }
    ]
  },
  {
    slug: 'auditvane-rule-av-006-risk-ca-anomaly',
    layoutVariant: 'reference',
    seoTitle: 'AuditVane Rule AV-006: Risk & CA Anomaly',
    title: 'AuditVane Rule AV-006 Reference: High-Risk Sign-In and CA Anomaly Tuning',
    description: 'Reference guide for AuditVane rule AV-006 covering Entra ID riskLevelDuringSignIn, Conditional Access failures, and authentication challenge errors.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'AuditVane rule AV-006 CA anomaly',
    mitreId: 'T1110',
    relatedRules: ['AV-006', 'AV-002', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'AuditVane rule AV-006 detects High-severity identity risk and policy friction in Entra ID sign-in logs. It fires on medium or high sign-in or aggregated risk levels, Conditional Access failures, and key authentication challenge or credential error conditions checked by engine.js. Analysts separate benign travel or expired password issues from credential attacks and session replay anomalies.',
    intro: [
      'Entra ID Identity Protection and Conditional Access surface early Credential Access (T1110) and authentication bypass pressure before mailbox tampering starts.',
      'Rule AV-006 consolidates risk scores, policy blocks, and challenge interruptions into a single triage bucket inside AuditVane.'
    ],
    deepDive: [
      'Engine.js evaluates riskLevelDuringSignIn and riskLevelAggregated for high or medium values, conditionalAccessStatus equal to failure, and status codes reflecting Conditional Access blocks, MFA requirements, and invalid credential errors.'
    ],
    scenario: [
      'A sign-in batch for eng.lead@contoso-demo.invalid shows repeated Conditional Access failures from 192.0.2.144 followed by a medium-risk sign-in warning. AV-006 groups those signals so analysts confirm whether valid MFA protected the account.'
    ],
    fieldTable: [
      ['riskLevelDuringSignIn', 'Real-time Entra risk rating', 'medium or high'],
      ['riskLevelAggregated', 'Overall account risk score', 'medium or high'],
      ['conditionalAccessStatus', 'Policy decision result', 'failure indicates blocked access'],
      ['status.errorCode', 'Entra authentication outcome code', 'CA block, MFA prompt, or bad password'],
      ['riskReason', 'Telemetry trigger explanation', 'Unfamiliar sign-in or anonymous IP']
    ],
    comparisonTitle: 'Benign Policy Friction vs. AV-006 Incident Signal',
    comparisonHeaders: ['Condition', 'Benign User Friction', 'High-Signal Threat Indicator'],
    comparisonRows: [
      ['Error Pattern', 'Single mistyped password from office IP', 'Repeated MFA/CA failures across unknown IPs'],
      ['Risk Level', 'none with compliant device', 'medium or high with unmanaged device'],
      ['Outcome', 'User passes MFA from corporate VPN', 'Followed by AV-003 or AV-004 events']
    ],
    jsonTitle: 'Illustrative AV-006 Risky Sign-In Record',
    jsonSample: '{\n  "createdDateTime": "2026-12-08T13:11:09Z",\n  "userPrincipalName": "eng.lead@contoso-demo.invalid",\n  "ipAddress": "192.0.2.144",\n  "riskLevelDuringSignIn": "high",\n  "conditionalAccessStatus": "failure",\n  "status": { "errorCode": 53003 }\n}',
    jsonWalkthrough: [
      'Both riskLevelDuringSignIn and conditionalAccessStatus satisfy AV-006 independently, flagging policy enforcement under elevated risk.'
    ],
    commandTitle: 'Identity Risk & CA Failure KQL',
    commandSample: 'SigninLogs\n| where RiskLevelDuringSignIn in ("high","medium") or ConditionalAccessStatus == "failure"',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'UserPrincipalName              RiskLevel  ConditionalAccessStatus  IPAddress\neng.lead@contoso-demo.invalid  high       failure                  192.0.2.144',
    triageSteps: [
      'Separate blocked AV-006 attempts from succeeded sessions sharing the same IP or user.',
      'Inspect riskReason and appliedConditionalAccessPolicies for policy coverage gaps.',
      'Verify suspicious sign-in prompts directly with affected employees.',
      'Escalate users showing AV-006 hits alongside AV-004 or AV-009 activity.'
    ],
    verificationChecklist: [
      'High-risk sign-ins have confirmed user intent or revoked sessions.',
      'Conditional Access policy gaps are documented for remediation.',
      'Related successful logins from flagged IPs are reviewed.'
    ],
    pitfalls: [
      'A blocked Conditional Access attempt proves policy stopped that request, not that the password remains secret; always consider credential rotation after confirmed bad-actor prompts.'
    ],
    faqs: [
      { q: 'Does medium sign-in risk trigger AV-006?', a: 'Yes, engine.js flags both medium and high values on riskLevelDuringSignIn and riskLevelAggregated.' },
      { q: 'Why do MFA prompt failures appear in AV-006?', a: 'Repeated MFA interruptions help surface credential guessing and fatigue attacks before compromise.' },
      { q: 'What licenses supply full riskLevelDuringSignIn data?', a: 'Entra ID P2 licensing populates full Identity Protection risk fields in sign-in exports.' }
    ]
  },
  {
    slug: 'auditvane-rule-av-007-mailbox-recon-triage',
    layoutVariant: 'walkthrough',
    seoTitle: 'AuditVane Rule AV-007: Mailbox Recon Triage',
    title: 'AuditVane Rule AV-007 Walkthrough: Mailbox Search and MailItemsAccessed Triage',
    description: 'Walk through AuditVane rule AV-007 to scope financial keyword searches and anomalous MailItemsAccessed exposure inside Microsoft Purview audit logs.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'AuditVane rule AV-007 MailItemsAccessed',
    mitreId: 'T1114',
    relatedRules: ['AV-007', 'AV-001', 'AV-005'],
    readTime: '7 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'AuditVane rule AV-007 flags High-severity Collection signals on MailItemsAccessed telemetry and Exchange or SharePoint SearchQueryInitiated events containing sensitive keywords like wire, invoice, bank, ACH, IBAN, routing, password, credential, MFA, payroll, or payment. Analysts pair AV-007 hits with session IPs and timestamps to determine which threads or secrets may have been exposed during an intrusion.',
    intro: [
      'Before sending fraudulent requests or stealing credentials, intruders typically search mailboxes and bind sensitive message items under Email Collection (T1114).',
      'AV-007 narrows noisy telemetry to access binds and targeted financial or credential search queries inside Purview exports.'
    ],
    deepDive: [
      'In engine.js, AV-007 always fires on exact mailitemsaccessed operations and conditionally fires on searchqueryinitiated operations when the event text matches eleven payment or credential terms.'
    ],
    scenario: [
      'Following an alert on controller@contoso-demo.invalid from 198.51.100.91, AV-007 highlights a SearchQueryInitiatedExchange query for "wire invoice" followed by MailItemsAccessed bind events. Scoping the accessed folders confirms which vendor threads require notification.'
    ],
    fieldTable: [
      ['Operation', 'Exchange or SharePoint access event', 'MailItemsAccessed, SearchQueryInitiatedExchange'],
      ['AuditData.QueryText', 'User-entered search keyword string', 'Matches wire, invoice, password, ACH, payroll'],
      ['AuditData.ClientIPAddress', 'Client IP performing the search', 'Unexpected external IP like 198.51.100.91'],
      ['AuditData.OperationProperties', 'Access type metadata', 'MailAccessType=Bind vs. Sync'],
      ['AuditData.Folders', 'Accessed mailbox folder references', 'Inbox or Sent Items during attacker window']
    ],
    comparisonTitle: 'Routine Employee Search vs. AV-007 Recon Pattern',
    comparisonHeaders: ['Dimension', 'Normal Daily Search', 'Post-Compromise Recon'],
    comparisonRows: [
      ['Query Scope', 'Specific colleague or project name', 'Broad terms like wire, invoice, password, MFA'],
      ['Client IP', 'Established corporate endpoint', 'New proxy IP matching AV-003 or AV-009'],
      ['Follow-up', 'Standard reply or calendar work', 'Precedes AV-001 rule or external message']
    ],
    jsonTitle: 'Illustrative AV-007 Search Event Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-09T08:45:10Z",\n  "Operation": "SearchQueryInitiatedExchange",\n  "UserId": "controller@contoso-demo.invalid",\n  "ClientIPAddress": "198.51.100.91",\n  "QueryText": "wire OR invoice"\n}',
    jsonWalkthrough: [
      'The keyword terms in QueryText satisfy the AV-007 filter immediately, prioritizing this event ahead of benign searches.'
    ],
    commandTitle: 'Mailbox Reconnaissance KQL',
    commandSample: 'OfficeActivity\n| where Operation in ("MailItemsAccessed","SearchQueryInitiatedExchange","SearchQueryInitiatedSharePoint")',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'Operation                      UserId                           ClientIPAddress\nSearchQueryInitiatedExchange   controller@contoso-demo.invalid  198.51.100.91',
    triageSteps: [
      'Filter AV-007 alerts to isolate SearchQueryInitiated hits carrying financial or secret terms.',
      'Correlate MailItemsAccessed timestamps with verified suspicious IP windows.',
      'Review accessed folder details to list impacted customer, vendor, or credential threads.',
      'Rotate any credentials referenced in potentially viewed emails.'
    ],
    verificationChecklist: [
      'All targeted search queries are tied to known user or attacker sessions.',
      'Impacted financial and credential threads are inventoried for legal review.',
      'Exposed vendor contacts or internal secrets are flagged for follow-up.'
    ],
    pitfalls: [
      'MailItemsAccessed generates high volume from benign Outlook sync traffic; always anchor scoping on verified anomalous IPs or correlated alerts rather than counting raw rows alone.'
    ],
    faqs: [
      { q: 'Does AV-007 inspect SharePoint searches?', a: 'Yes, any operation containing searchqueryinitiated matches when the sensitive keyword list hits.' },
      { q: 'Why does MailItemsAccessed always fire AV-007?', a: 'AuditVane surfaces it directly so analysts can correlate exact bind/sync timestamps inside smaller incident CSV exports.' },
      { q: 'What helps prove no email was read during an intrusion?', a: 'Verifying MailItemsAccessed absence alongside clean sign-in windows strengthens non-access assessments.' }
    ]
  },
  {
    slug: 'auditvane-rule-av-008-transport-forwarding',
    layoutVariant: 'hunting',
    seoTitle: 'AuditVane Rule AV-008: Transport Forwarding',
    title: 'AuditVane Rule AV-008 Hunting Guide: External Transport and Mailbox Forwarding',
    description: 'Hunt unauthorized New-TransportRule, Set-TransportRule, outbound spam policy changes, and Set-Mailbox forwarding with AuditVane rule AV-008.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'AuditVane rule AV-008 transport forwarding',
    mitreId: 'T1114',
    relatedRules: ['AV-008', 'AV-001', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'AuditVane rule AV-008 alerts on High-severity Exchange forwarding changes spanning New-TransportRule, Set-TransportRule, Set-HostedOutboundSpamFilterPolicy, and Set-Mailbox operations that reference ForwardingSmtpAddress, ForwardingAddress, or DeliverTo parameters. Defenders use AV-008 to detect tenant-wide or mailbox-level mail exfiltration that bypasses personal inbox rules and persists across password resets.',
    intro: [
      'Unlike per-user inbox rules caught by AV-001, transport rules and mailbox forwarding attributes operate at the Exchange administrative layer under Collection (T1114).',
      'Rule AV-008 highlights administrative forwarding and outbound spam-policy loosening so SOC teams detect broad external diversion early.'
    ],
    deepDive: [
      'In engine.js, AV-008 matches exact new-transportrule, set-transportrule, and set-hostedoutboundspamfilterpolicy operations, plus set-mailbox records containing forwardingsmtpaddress, forwardingaddress, or deliverto strings.'
    ],
    scenario: [
      'An administrator account (exch.admin@contoso-demo.invalid) executes Set-Mailbox from 203.0.113.66 setting ForwardingSmtpAddress to an external domain. AV-008 flags the change before sustained outbound mail copies escape.'
    ],
    fieldTable: [
      ['Operation', 'Exchange transport or mailbox cmdlet', 'New-TransportRule, Set-Mailbox'],
      ['AuditData.Parameters.ForwardingSmtpAddress', 'External forwarding SMTP target', 'Unapproved external drop address'],
      ['AuditData.Parameters.DeliverToMailboxAndForward', 'Dual-delivery flag value', 'True keeps copies hidden in normal inbox'],
      ['UserId', 'Admin or delegated identity', 'Unexpected account outside IT change group'],
      ['AuditData.ClientIP', 'Originating command IP address', 'Non-corporate IP such as 203.0.113.66']
    ],
    comparisonTitle: 'Authorized Mail Routing vs. AV-008 External Diversion',
    comparisonHeaders: ['Attribute', 'Approved Change', 'Unauthorized Forwarding'],
    comparisonRows: [
      ['Change Control', 'Linked to CAB ticket and named owner', 'No ticket or off-hours execution'],
      ['Destination', 'Internal archive or verified partner', 'Unrecognized free-mail or new domain'],
      ['Spam Policy', 'AutoForwardingMode remains controlled', 'Set-HostedOutboundSpamFilterPolicy loosened']
    ],
    jsonTitle: 'Illustrative AV-008 Set-Mailbox Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-09T19:04:33Z",\n  "Operation": "Set-Mailbox",\n  "UserId": "exch.admin@contoso-demo.invalid",\n  "ClientIP": "203.0.113.66",\n  "Parameters": [\n    { "Name": "Identity", "Value": "ceo@contoso-demo.invalid" },\n    { "Name": "ForwardingSmtpAddress", "Value": "smtp:archive@external-demo.invalid" }\n  ]\n}',
    jsonWalkthrough: [
      'Because ForwardingSmtpAddress appears in the parameters blob alongside Set-Mailbox, AV-008 promotes this record directly to High severity.'
    ],
    commandTitle: 'Check Tenant Forwarding Configuration',
    commandSample: 'Get-TransportRule | Format-Table Name, State, Priority\nGet-Mailbox -ResultSize Unlimited | Where-Object { $_.ForwardingSmtpAddress -ne $null } | Select-Object UserPrincipalName, ForwardingSmtpAddress',
    commandOutputTitle: 'Sample Forwarding Output',
    commandOutputSample: 'UserPrincipalName            ForwardingSmtpAddress\nceo@contoso-demo.invalid     smtp:archive@external-demo.invalid',
    triageSteps: [
      'Review AV-008 alerts and list target mailboxes, rules, and outbound spam policies.',
      'Cross-check executing administrators against approved change management tickets.',
      'Clear unauthorized ForwardingSmtpAddress attributes and disable suspect transport rules.',
      'Audit AV-011 role grants and AV-012 logging changes in the same window.'
    ],
    verificationChecklist: [
      'Get-TransportRule confirms zero unauthorized forwarding or blind-copy rules.',
      'No unapproved ForwardingSmtpAddress values exist on tenant mailboxes.',
      'Outbound spam filter policy blocks unauthorized automatic external forwarding.'
    ],
    pitfalls: [
      'Checking only Get-InboxRule misses mailbox-level ForwardingSmtpAddress and tenant transport rules entirely; always audit both layers during containment.'
    ],
    faqs: [
      { q: 'Why does AV-008 watch Set-HostedOutboundSpamFilterPolicy?', a: 'Relaxing outbound auto-forwarding controls enables external diversion that Microsoft otherwise blocks by default.' },
      { q: 'Does Set-Mailbox without forwarding trigger AV-008?', a: 'No, engine.js requires forwardingsmtpaddress, forwardingaddress, or deliverto in the record text.' },
      { q: 'Can standard users modify transport rules?', a: 'No, transport rules require Exchange admin permissions, signaling elevated compromise when unauthorized.' }
    ]
  },
  {
    slug: 'auditvane-rule-av-009-geo-velocity-hopping',
    layoutVariant: 'playbook',
    seoTitle: 'AuditVane Rule AV-009: Geo-Velocity Hopping',
    title: 'AuditVane Rule AV-009 Playbook: Multi-Country and Rapid IP Hopping Triage',
    description: 'Investigate AuditVane rule AV-009 alerts for accounts appearing across 2+ countries or 3+ distinct external IPs within the same incident log export.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'AuditVane rule AV-009 geo-velocity',
    mitreId: 'T1078',
    relatedRules: ['AV-009', 'AV-003', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'AuditVane rule AV-009 flags High-severity Valid Accounts anomalies when one user actor appears across two or more countries or three or more distinct external IP addresses inside the loaded log window. Responders validate corporate VPNs, mobile roaming, and travel schedules first, then investigate proxy-like IP hopping correlated with scripted user-agents, inbox rules, or risky sign-in alerts.',
    intro: [
      'Residential proxies and rotating cloud egress make session replay and password spraying look dispersed under Valid Accounts (T1078).',
      'Rule AV-009 aggregates countries and distinct IPs per actor directly across the imported CSV or JSON dataset inside browser memory.'
    ],
    deepDive: [
      'Unlike single-row rules, engine.js builds actorCountries and actorIps maps across the full loaded file set, firing AV-009 on every row for an actor exceeding 1 country or 2 distinct IPs.'
    ],
    scenario: [
      'Exported logs for cfo@contoso-demo.invalid show access from corporate office IP 192.0.2.10 plus 198.51.100.15 and 203.0.113.40 across two countries within one afternoon. AV-009 flags the account, separating normal travel from rapid proxy hopping.'
    ],
    fieldTable: [
      ['actor (UPN / UserId)', 'Normalized lowercased identity key', 'Groups dispersed records per account'],
      ['location.countryOrRegion', 'Sign-in country code', '2+ distinct countries trigger AV-009'],
      ['ipAddress / ClientIP', 'External source address', '3+ distinct IPs trigger AV-009'],
      ['networkLocationDetails', 'ASN or named location context', 'Hosting/proxy ranges vs. corporate egress'],
      ['createdDateTime / CreationTime', 'UTC event timestamp', 'Reveals impossible travel windows']
    ],
    comparisonTitle: 'Mobile Roaming vs. AV-009 Proxy Hopping',
    comparisonHeaders: ['Characteristic', 'Normal Hybrid Worker', 'Suspicious IP Hopping'],
    comparisonRows: [
      ['Country Count', 'Single country or planned trip', 'Multiple countries within minutes'],
      ['ASN Profile', 'Home ISP, mobile carrier, corporate VPN', 'Rotating hosting or residential proxy ASNs'],
      ['Correlated Rules', 'No AV-001, AV-003, or AV-004 hits', 'Pairs with scripted UAs or rule creation']
    ],
    jsonTitle: 'Illustrative AV-009 Multi-IP Sequence',
    jsonSample: '{\n  "userPrincipalName": "cfo@contoso-demo.invalid",\n  "observedCountries": ["US", "DE"],\n  "observedIPs": ["192.0.2.10", "198.51.100.15", "203.0.113.40"],\n  "windowMinutes": 42,\n  "rule": "AV-009"\n}',
    jsonWalkthrough: [
      'Both threshold conditions are exceeded in this summary, causing AuditVane to annotate the actor events with AV-009 for rapid timeline review.'
    ],
    commandTitle: 'Multi-IP Sign-In Summary KQL',
    commandSample: 'SigninLogs\n| summarize Countries=make_set(LocationDetails.countryOrRegion), IPs=dcount(IPAddress) by UserPrincipalName\n| where IPs >= 3',
    commandOutputTitle: 'Sample Aggregation Output',
    commandOutputSample: 'UserPrincipalName         Countries   IPs\ncfo@contoso-demo.invalid  ["US","DE"] 3',
    triageSteps: [
      'Review AV-009 actors sorted by distinct country count and total unique IPs.',
      'Exclude known corporate VPN gateways and confirmed international travel.',
      'Inspect timestamps between distinct countries for impossible travel intervals.',
      'Pivot on unexpected IPs to check AV-001, AV-003, and AV-010 events across the tenant.'
    ],
    verificationChecklist: [
      'Corporate egress IPs and mobile roaming are separated from unverified addresses.',
      'Users with impossible-travel sequences are contacted out-of-band.',
      'Confirmed anomalous sessions are revoked and flagged IPs reviewed tenant-wide.'
    ],
    pitfalls: [
      'Long multi-month log exports naturally push traveling or mobile workers past three IPs; scope exports tightly around incident windows for cleaner signal.'
    ],
    faqs: [
      { q: 'What triggers AV-009 exactly?', a: 'At least two distinct countries or at least three distinct external IP addresses for the same lowercased actor.' },
      { q: 'Does VPN split-tunneling cause false positives?', a: 'Yes, corporate VPN exits combined with home or mobile ISPs can cross three IPs inside one export.' },
      { q: 'Does AV-009 work across combined files?', a: 'Yes, AuditVane aggregates countries and IPs across all CSV and JSON logs loaded together.' }
    ]
  },
  {
    slug: 'auditvane-rule-av-010-sharepoint-exfil-rule',
    layoutVariant: 'reference',
    seoTitle: 'AuditVane Rule AV-010: SharePoint Exfil Rule',
    title: 'AuditVane Rule AV-010 Reference: SharePoint and OneDrive Exfiltration Tuning',
    description: 'Tune AuditVane rule AV-010 for anonymous sharing links, SharingSet events, and burst FileDownloaded or FileSyncDownloadedFull exfiltration.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'AuditVane rule AV-010 SharePoint exfil',
    mitreId: 'T1530',
    relatedRules: ['AV-010', 'AV-005', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'AuditVane rule AV-010 raises High-severity Cloud Storage Exfiltration alerts on AnonymousLinkCreated, CompanyLinkCreated, AddedToSecureLink, and SharingSet operations, plus FileDownloaded or FileSyncDownloadedFull bursts when a single actor reaches three or more downloads in the loaded logs. Analysts review shared targets, external IPs, and sensitive folders before revoking links and quantifying data exposure.',
    intro: [
      'SharePoint and OneDrive hold contracts, financial sheets, and credentials targeted under Data from Cloud Storage (T1530) and Exfiltration (T1567).',
      'Rule AV-010 combines broad sharing-link events with download-count thresholds to expose bulk collection inside incident exports.'
    ],
    deepDive: [
      'In engine.js, AV-010 triggers unconditionally on link-creation or SharingSet operations and conditionally on FileDownloaded or FileSyncDownloadedFull once actorDownloads reaches 3 or more.'
    ],
    scenario: [
      'An export for legal.ops@contoso-demo.invalid shows an AnonymousLinkCreated event on a Q4 folder plus five FileDownloaded events from 198.51.100.120. AV-010 flags the sequence so responders revoke the public link and scope downloaded files.'
    ],
    fieldTable: [
      ['Operation', 'SharePoint or OneDrive activity', 'AnonymousLinkCreated, SharingSet, FileDownloaded'],
      ['AuditData.ObjectId', 'URL path of shared or downloaded file', 'Sensitive finance, HR, or legal site path'],
      ['AuditData.UserId', 'Actor creating link or downloading', 'Compromised or departing employee account'],
      ['AuditData.ClientIP', 'Request source IP address', 'Non-corporate IP such as 198.51.100.120'],
      ['AuditData.SourceFileName', 'Target document filename', 'Contracts, payroll, or credentials files']
    ],
    comparisonTitle: 'Routine Collaboration vs. AV-010 Exfiltration',
    comparisonHeaders: ['Factor', 'Expected Team Sharing', 'AV-010 Risky Pattern'],
    comparisonRows: [
      ['Link Audience', 'Specific named internal colleagues', 'Anonymous or broad company-wide link'],
      ['Download Pace', 'Few files from office network', 'Burst downloads across unrelated folders'],
      ['IP Context', 'Known workstation or VPN IP', 'Correlates with AV-009 or AV-003 hits']
    ],
    jsonTitle: 'Illustrative AV-010 Sharing Link Event',
    jsonSample: '{\n  "CreationTime": "2026-12-10T15:30:18Z",\n  "Operation": "AnonymousLinkCreated",\n  "UserId": "legal.ops@contoso-demo.invalid",\n  "ClientIP": "198.51.100.120",\n  "ObjectId": "https://contoso.sharepoint.invalid/sites/Legal/Q4_Summary.xlsx"\n}',
    jsonWalkthrough: [
      'AnonymousLinkCreated fires AV-010 immediately, exposing the target document URL and initiating IP for rapid containment.'
    ],
    commandTitle: 'SharePoint Exfiltration KQL',
    commandSample: 'OfficeActivity\n| where Operation in ("AnonymousLinkCreated","SharingSet","FileDownloaded","FileSyncDownloadedFull")\n| project TimeGenerated, UserId, Operation, OfficeObjectId, ClientIP',
    commandOutputTitle: 'Sample KQL Result Summary',
    commandOutputSample: 'Operation             UserId                         ClientIP\nAnonymousLinkCreated  legal.ops@contoso-demo.invalid 198.51.100.120',
    triageSteps: [
      'Filter AV-010 alerts and separate anonymous link events from download bursts.',
      'Check ObjectId paths to identify sensitive intellectual property or regulated data.',
      'Revoke unauthorized anonymous or company-wide links immediately.',
      'Export the list of downloaded files for privacy and legal impact review.'
    ],
    verificationChecklist: [
      'Unauthorized sharing links are removed from affected SharePoint and OneDrive items.',
      'High-sensitivity downloaded files are logged with timestamps and actor IPs.',
      'External sharing policies are reviewed for least-privilege scope.'
    ],
    pitfalls: [
      'OneDrive sync clients legitimately emit FileSyncDownloadedFull during new laptop setup; cross-check device IP and actor identity before escalating benign sync bursts.'
    ],
    faqs: [
      { q: 'What download count triggers AV-010?', a: 'Three or more FileDownloaded or FileSyncDownloadedFull events by the same actor inside the loaded dataset.' },
      { q: 'Does CompanyLinkCreated trigger AV-010?', a: 'Yes, engine.js checks AnonymousLinkCreated, CompanyLinkCreated, AddedToSecureLink, and SharingSet.' },
      { q: 'Why review OAuth alerts alongside AV-010?', a: 'Apps holding Files.Read scopes (AV-005) can export cloud files without browser sessions.' }
    ]
  },
  {
    slug: 'auditvane-rule-av-011-role-escalation-reset',
    layoutVariant: 'walkthrough',
    seoTitle: 'AuditVane Rule AV-011: Role Escalation Rule',
    title: 'AuditVane Rule AV-011 Walkthrough: Privileged Role Escalation and Password Reset',
    description: 'Walk through AuditVane rule AV-011 for directory role assignments, PIM activations, role setting changes, password resets, and StrongAuth disablement.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'AuditVane rule AV-011 role escalation',
    mitreId: 'T1098',
    relatedRules: ['AV-011', 'AV-004', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'AuditVane rule AV-011 emits Critical alerts on Entra ID directory role additions, eligible PIM role updates, role setting modifications, password resets, and StrongAuth disablement. Because privilege escalation expands blast radius across the entire tenant, responders confirm change tickets immediately, audit the acting administrator session, revert unauthorized assignments, and rotate impacted privileged credentials.',
    intro: [
      'Privilege escalation via cloud roles (T1098) converts a single compromised account into tenant-wide administrative control.',
      'Rule AV-011 highlights directory role grants and administrative account resets so SOC teams verify authorization before secondary persistence spreads.'
    ],
    deepDive: [
      'In engine.js, AV-011 matches operations containing add member to role, add eligible member to role, update role setting, reset user password, or disable strongauth.'
    ],
    scenario: [
      'An AuditLogs trace shows helpdesk@contoso-demo.invalid adding svc.backup@contoso-demo.invalid to a privileged directory role from 192.0.2.211 outside maintenance hours. AV-011 triggers a Critical card, driving swift ticket verification and rollback.'
    ],
    fieldTable: [
      ['OperationName', 'Entra role or credential change', 'Add member to role, Reset user password'],
      ['initiatedBy.user.userPrincipalName', 'Admin actor executing change', 'Check for compromised helpdesk or admin'],
      ['targetResources.displayName', 'Modified user or role name', 'Global, Exchange, or Privileged Role Admin'],
      ['modifiedProperties', 'Old and new role attributes', 'Role GUID or assignment state change'],
      ['result', 'Execution status in Entra ID', 'success confirms active elevation']
    ],
    comparisonTitle: 'Planned Admin Change vs. AV-011 Unauthorized Escalation',
    comparisonHeaders: ['Check', 'Authorized Change', 'Suspicious Elevation'],
    comparisonRows: [
      ['Approval', 'Approved ticket and PIM justification', 'No ticket or vague ad-hoc text'],
      ['Target Account', 'Named admin on dedicated account', 'Unfamiliar or dormant backup account'],
      ['Timing', 'Normal change window', 'Follows AV-006 or AV-009 alert']
    ],
    jsonTitle: 'Illustrative AV-011 Role Grant Payload',
    jsonSample: '{\n  "activityDateTime": "2026-12-11T03:18:02Z",\n  "operationName": "Add member to role",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "helpdesk@contoso-demo.invalid", "ipAddress": "192.0.2.211" } },\n  "targetResources": [{ "userPrincipalName": "svc.backup@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Add member to role triggers AV-011 directly, spotlighting both the initiating operator and elevated target account.'
    ],
    commandTitle: 'Role Escalation & Reset KQL',
    commandSample: 'AuditLogs\n| where OperationName has_any ("Add member to role","Add eligible member to role","Reset user password")',
    commandOutputTitle: 'Sample KQL Result Summary',
    commandOutputSample: 'OperationName       Initiator                        Target\nAdd member to role  helpdesk@contoso-demo.invalid    svc.backup@contoso-demo.invalid',
    triageSteps: [
      'Triage every AV-011 alert against active IT change requests and PIM approvals.',
      'Investigate the initiating admin IP and recent sign-ins for compromise.',
      'Remove unauthorized permanent or eligible role assignments immediately.',
      'Reset affected passwords, revoke sessions, and audit AV-012 tampering logs.'
    ],
    verificationChecklist: [
      'All privileged role memberships match authorized owner rosters.',
      'Compromised admin accounts have sessions revoked and credentials rotated.',
      'No unauthorized role setting relaxations remain in PIM.'
    ],
    pitfalls: [
      'Check eligible role additions, not only permanent assignments; an attacker granted eligible status can escalate quietly later during off-hours.'
    ],
    faqs: [
      { q: 'Does AV-011 monitor PIM role updates?', a: 'Yes, add eligible member to role and update role setting both match AV-011.' },
      { q: 'Why are password resets grouped inside AV-011?', a: 'Unauthorized admin password resets frequently pair with role changes or MFA suppression during takeovers.' },
      { q: 'What severity is AV-011?', a: 'AuditVane classifies AV-011 as Critical due to tenant-wide administrative impact.' }
    ]
  },
  {
    slug: 'auditvane-rule-av-012-audit-tampering-rule',
    layoutVariant: 'hunting',
    seoTitle: 'AuditVane Rule AV-012: Audit Tampering Rule',
    title: 'AuditVane Rule AV-012 Hunting Guide: Audit Logging and eDiscovery Tampering',
    description: 'Hunt Set-AdminAuditLogConfig, Remove-MailboxSearch, New-ComplianceSearchAction, and HardDelete events with AuditVane rule AV-012 in M365 logs.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'AuditVane rule AV-012 audit tampering',
    mitreId: 'T1562',
    relatedRules: ['AV-012', 'AV-011', 'AV-008'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'AuditVane rule AV-012 detects High-severity Defense Evasion attempts covering Set-AdminAuditLogConfig, Remove-MailboxSearch, New-ComplianceSearchAction, and HardDelete operations. Defenders use AV-012 to spot audit suppression, eDiscovery interference, or aggressive evidence deletion. After confirming whether an approved legal hold or retention workflow ran, teams verify UnifiedAuditLogIngestionEnabled remains True and preserve surviving telemetry outside the tenant.',
    intro: [
      'Impacting cloud logging and search visibility (T1562) slows incident scoping and hides follow-on actions inside Microsoft 365.',
      'Rule AV-012 spotlights high-risk logging, compliance search, and purge actions in Purview Unified Audit Logs.'
    ],
    deepDive: [
      'Engine.js inspects normalized operations for set-adminauditlogconfig, remove-mailboxsearch, new-compliancesearchaction, and harddelete substrings, prioritizing them as High severity.'
    ],
    scenario: [
      'A hunt reveals sec.temp@contoso-demo.invalid issuing Set-AdminAuditLogConfig from 203.0.113.99 after an AV-011 role elevation. AV-012 alerts instantly, letting responders verify ingestion status and export surviving audit logs immediately.'
    ],
    fieldTable: [
      ['Operation', 'Audit, compliance, or purge action', 'Set-AdminAuditLogConfig, HardDelete'],
      ['AuditData.Parameters', 'Cmdlet toggles and targets', 'UnifiedAuditLogIngestionEnabled=False'],
      ['UserId', 'Executing admin or mailbox user', 'Recently elevated or anomalous operator'],
      ['AuditData.ClientIP', 'Originating command IP', 'Unexpected address like 203.0.113.99'],
      ['AuditData.ResultStatus', 'Whether change succeeded', 'Succeeded demands urgent verification']
    ],
    comparisonTitle: 'Authorized Purview Job vs. AV-012 Tampering',
    comparisonHeaders: ['Factor', 'Legal / Compliance Task', 'Defense Evasion Attempt'],
    comparisonRows: [
      ['Operator Role', 'Authorized Compliance Administrator', 'Unexpected newly elevated account'],
      ['Action Scope', 'Documented eDiscovery export case', 'Disabling logging or purging evidence'],
      ['Correlation', 'Standalone approved request', 'Follows AV-011, AV-001, or AV-008']
    ],
    jsonTitle: 'Illustrative AV-012 Audit Config Event',
    jsonSample: '{\n  "CreationTime": "2026-12-11T21:12:50Z",\n  "Operation": "Set-AdminAuditLogConfig",\n  "UserId": "sec.temp@contoso-demo.invalid",\n  "ClientIP": "203.0.113.99",\n  "Parameters": [{ "Name": "UnifiedAuditLogIngestionEnabled", "Value": "False" }]\n}',
    jsonWalkthrough: [
      'Parameters expose the exact toggle attempted against audit ingestion, prioritizing immediate configuration verification.'
    ],
    commandTitle: 'Verify Audit Ingestion & Hunt AV-012',
    commandSample: 'Get-AdminAuditLogConfig | Select-Object UnifiedAuditLogIngestionEnabled\nOfficeActivity | where Operation in ("Set-AdminAuditLogConfig","Remove-MailboxSearch","New-ComplianceSearchAction","HardDelete")',
    commandOutputTitle: 'Sample Verification Output',
    commandOutputSample: 'UnifiedAuditLogIngestionEnabled\n-------------------------------\nTrue',
    triageSteps: [
      'Inspect every AV-012 alert to verify whether legal or compliance teams authorized it.',
      'Run Get-AdminAuditLogConfig to verify UnifiedAuditLogIngestionEnabled is True.',
      'Preserve available Unified Audit Log and Sign-In exports offline immediately.',
      'Audit preceding AV-011 role grants to trace how the actor gained admin rights.'
    ],
    verificationChecklist: [
      'Unified Audit Log ingestion is verified enabled.',
      'Compliance searches and mailbox holds are intact.',
      'Offline forensic copies of surviving logs are preserved.'
    ],
    pitfalls: [
      'Disabling audit logging creates blind spots going forward; corroborate timing using Entra ID Sign-In logs and mailbox Recoverable Items when Purview rows stop.'
    ],
    faqs: [
      { q: 'Does HardDelete always indicate an attacker?', a: 'No, users and retention jobs can purge mail; correlate HardDelete spikes with unusual IPs or role changes.' },
      { q: 'Why watch New-ComplianceSearchAction?', a: 'Compliance search actions can export or purge content across multiple tenant mailboxes at once.' },
      { q: 'What is the first command after an AV-012 config hit?', a: 'Verify Get-AdminAuditLogConfig reports UnifiedAuditLogIngestionEnabled as True.' }
    ]
  },
  {
    slug: 'mitre-t1078-004-valid-cloud-accounts-m365',
    layoutVariant: 'playbook',
    seoTitle: 'MITRE T1078 Valid Cloud Accounts Hunt',
    title: 'MITRE ATT&CK T1078 Playbook: Hunting Valid Cloud Accounts Abuse in M365',
    description: 'Detect and contain Valid Cloud Accounts abuse (T1078) in Microsoft 365 and Entra ID logs using AV-002, AV-006, and AV-009 correlation workflows.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1078 valid cloud accounts M365',
    mitreId: 'T1078',
    relatedRules: ['AV-002', 'AV-009', 'AV-006'],
    readTime: '8 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'Valid Accounts (T1078) enables Initial Access, Persistence, and Defense Evasion in Microsoft 365 whenever legitimate cloud credentials are used by unauthorized actors. Because logins look structurally valid, defenders correlate Entra ID sign-in metadata—device compliance, client app, geo-velocity, and risk signals—via AuditVane rules AV-002, AV-006, and AV-009 to isolate abnormal sessions and trigger containment.',
    intro: [
      'Valid cloud account misuse blends into daily workforce traffic because authentication relies on genuine tenant identities rather than malformed payloads.',
      'This playbook shows how to pivot from Entra ID sign-in anomalies to mailbox and file actions using local AuditVane analysis.'
    ],
    deepDive: [
      'Across Entra ID and Purview telemetry, behavioral deltas—legacy protocols, unmanaged devices, unfamiliar locations, and multi-IP sessions—separate valid employee work from hijacked cloud sessions.'
    ],
    scenario: [
      'An account (director@contoso-demo.invalid) signs in via an unmanaged host from 198.51.100.41 shortly after normal office activity from 192.0.2.12. AV-009 and AV-006 link the sessions, triggering token revocation and mailbox inspection.'
    ],
    fieldTable: [
      ['userPrincipalName', 'Cloud account identity', 'Executive, finance, or privileged user'],
      ['ipAddress', 'Source authentication IP', 'Unfamiliar hosting or foreign address'],
      ['deviceDetail.isCompliant', 'Endpoint compliance status', 'false on unexpected personal device'],
      ['clientAppUsed', 'Protocol or app family', 'Legacy auth triggers AV-002'],
      ['riskLevelDuringSignIn', 'Entra risk assessment', 'medium or high flags AV-006']
    ],
    comparisonTitle: 'Normal Employee Login vs. T1078 Misuse',
    comparisonHeaders: ['Signal', 'Normal Workforce Session', 'T1078 Abuse Indicator'],
    comparisonRows: [
      ['Device Posture', 'Managed and compliant endpoint', 'Unmanaged browser or non-compliant client'],
      ['Location Pattern', 'Consistent office or home ISP', 'Rapid multi-country or multi-IP shifts'],
      ['Post-Login Action', 'Normal apps and meetings', 'Rules, searches, or link creation']
    ],
    jsonTitle: 'Illustrative T1078 Sign-In Context',
    jsonSample: '{\n  "createdDateTime": "2026-12-12T07:55:19Z",\n  "userPrincipalName": "director@contoso-demo.invalid",\n  "ipAddress": "198.51.100.41",\n  "deviceDetail": { "isCompliant": false },\n  "clientAppUsed": "Browser",\n  "riskLevelDuringSignIn": "medium"\n}',
    jsonWalkthrough: [
      'Pairing isCompliant false with an unfamiliar IP and medium sign-in risk differentiates the event from normal managed corporate logins.'
    ],
    commandTitle: 'Valid Accounts Anomaly KQL',
    commandSample: 'SigninLogs\n| where ResultType == 0\n| summarize IPs=dcount(IPAddress), Countries=dcount(LocationDetails.countryOrRegion) by UserPrincipalName\n| where IPs >= 3 or Countries >= 2',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'UserPrincipalName              IPs   Countries\ndirector@contoso-demo.invalid  3     2',
    triageSteps: [
      'Load Entra Sign-In JSON and Purview UAL CSV together in AuditVane.',
      'Triage AV-002, AV-006, and AV-009 hits to identify accounts with anomalous context.',
      'Confirm travel and device changes out-of-band with flagged users.',
      'Revoke sessions, reset credentials, and inspect post-login mail and file events.'
    ],
    verificationChecklist: [
      'Suspicious sessions are revoked and passwords rotated.',
      'MFA methods and OAuth grants are verified clean.',
      'Conditional Access policies restrict unmanaged risky sign-ins.'
    ],
    pitfalls: [
      'Assuming a successful MFA prompt guarantees a legitimate user misses session replay and approved fatigue prompts; always check device and IP context.'
    ],
    faqs: [
      { q: 'Which AuditVane rules map directly to T1078?', a: 'AV-002 (legacy auth) and AV-009 (geo-velocity IP hopping) align directly, supported by AV-006.' },
      { q: 'Why inspect post-login UAL events?', a: 'Post-login actions such as rules, searches, or downloads confirm whether an anomalous login caused impact.' },
      { q: 'Does disabling legacy auth stop all T1078 abuse?', a: 'No, it closes basic auth bypasses, while phishing-resistant MFA and risk policies address modern flows.' }
    ]
  },
  {
    slug: 'mitre-t1098-001-cloud-credentials-entra',
    layoutVariant: 'reference',
    seoTitle: 'MITRE T1098 Cloud Credentials Reference',
    title: 'MITRE ATT&CK T1098 Reference: Auditing Added Cloud Credentials in Entra ID',
    description: 'Reference guide for detecting unauthorized app secrets, certificates, and federated credentials added to Entra ID applications and service principals.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1098 cloud credentials Entra',
    mitreId: 'T1098',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'Under Persistence and Privilege Escalation (T1098), adding client secrets or certificates to Entra ID applications grants durable non-interactive API access independent of human passwords. AuditVane rule AV-005 flags service principal credential additions inside Entra AuditLogs so defenders can verify ownership, inspect assigned permissions, remove unauthorized keys, and audit subsequent application sign-in activity.',
    intro: [
      'Application owners and administrators can attach long-lived secrets or certificates to enterprise apps, creating powerful persistence paths under Account Manipulation (T1098).',
      'Monitoring credential additions ensures dormant or privileged applications cannot be silently weaponized for unattended Graph access.'
    ],
    deepDive: [
      'Entra AuditLogs emit credential mutations inside targetResources and modifiedProperties, recording which actor altered KeyDescription on an application or service principal object.'
    ],
    scenario: [
      'Logs show admin.temp@contoso-demo.invalid adding a new secret to a legacy reporting app from 203.0.113.105. AV-005 flags the mutation, revealing broad directory permissions that require immediate secret deletion.'
    ],
    fieldTable: [
      ['operationName', 'Application credential change event', 'Add service principal credentials'],
      ['targetResources.displayName', 'Modified app or service principal', 'Legacy or high-privilege automation app'],
      ['modifiedProperties.newValue', 'Added key or certificate metadata', 'Unexpected KeyDescription or expiry date'],
      ['initiatedBy.user.userPrincipalName', 'Operator performing the addition', 'Unexpected or compromised identity'],
      ['initiatedBy.user.ipAddress', 'Source IP of key change', 'External address like 203.0.113.105']
    ],
    comparisonTitle: 'Managed Key Rotation vs. Suspicious Credential Addition',
    comparisonHeaders: ['Attribute', 'Planned Rotation', 'Unauthorized Addition'],
    comparisonRows: [
      ['Owner Notice', 'Scheduled DevOps ticket', 'No rotation request or owner awareness'],
      ['Lifetime', 'Short-lived rotated certificate', 'Multi-year secret added off-hours'],
      ['Actor', 'Designated app owner or pipeline', 'Unrelated privileged admin account']
    ],
    jsonTitle: 'Illustrative T1098 Credential Event',
    jsonSample: '{\n  "activityDateTime": "2026-12-12T18:22:41Z",\n  "operationName": "Add service principal credentials",\n  "initiatedBy": { "user": { "userPrincipalName": "admin.temp@contoso-demo.invalid", "ipAddress": "203.0.113.105" } },\n  "targetResources": [{ "displayName": "LegacyReportSync" }]\n}',
    jsonWalkthrough: [
      'OperationName triggers AV-005 immediately, pointing analysts directly to LegacyReportSync to verify attached secrets and API roles.'
    ],
    commandTitle: 'Audit App Credential Changes KQL',
    commandSample: 'AuditLogs\n| where OperationName has_any ("service principal credentials","application credentials")\n| project ActivityDateTime, OperationName, InitiatedBy, TargetResources',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'OperationName                        App\nAdd service principal credentials    LegacyReportSync',
    triageSteps: [
      'Filter AV-005 alerts for credential update operations on apps and service principals.',
      'Confirm the change against application owner records and deployment pipelines.',
      'Remove unauthorized secrets or certificates and check assigned API roles.',
      'Review service principal sign-in logs for unexpected IP usage.'
    ],
    verificationChecklist: [
      'Unauthorized client secrets and certificates are deleted.',
      'App permissions adhere to least privilege.',
      'Service principal sign-ins show only authorized infrastructure IPs.'
    ],
    pitfalls: [
      'Do not stop at removing a secret from a service principal without checking its corresponding App Registration for duplicate credentials or federated trusts.'
    ],
    faqs: [
      { q: 'Which AuditVane rule catches app secret additions?', a: 'AV-005 detects Add service principal credentials directly.' },
      { q: 'Why do app secrets bypass user MFA?', a: 'Non-interactive application credentials authenticate without user MFA prompts.' },
      { q: 'What tactic includes cloud credential additions?', a: 'Account Manipulation (T1098) sits under Persistence and Privilege Escalation.' }
    ]
  },
  {
    slug: 'mitre-t1098-002-email-delegate-exchange',
    layoutVariant: 'walkthrough',
    seoTitle: 'MITRE T1098 Exchange Delegate Walkthrough',
    title: 'MITRE ATT&CK T1098 Walkthrough: Detecting Exchange Email Delegate Abuse',
    description: 'Trace unauthorized Add-MailboxPermission, Add-RecipientPermission, and folder delegate grants in Exchange Online audit logs during IR.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1098 email delegate Exchange',
    mitreId: 'T1098',
    relatedRules: ['AV-001', 'AV-008', 'AV-007'],
    readTime: '7 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'Unauthorized Exchange delegation lets one compromised or secondary account read or send mail on behalf of an executive without holding that target password, aligning with Account Manipulation (T1098). Defenders audit Add-MailboxPermission, Add-RecipientPermission, and folder-permission cmdlets in Purview logs, strip unapproved FullAccess or SendAs grants, and verify correlated inbox rules or forwarding configurations.',
    intro: [
      'Mailbox delegation enables quiet ongoing email access under Persistence (T1098) even if the target executive resets their password.',
      'This walkthrough traces how delegate grants appear inside Purview Unified Audit Logs and pairs them with AuditVane checks.'
    ],
    deepDive: [
      'Exchange Online logs delegation via Add-MailboxPermission (FullAccess), Add-RecipientPermission (SendAs), and Set-MailboxFolderPermission. Parameters disclose the exact target mailbox, trustee user, and access rights.'
    ],
    scenario: [
      'After an anomalous admin login, logs record Add-MailboxPermission granting FullAccess on treasury@contoso-demo.invalid to intern.test@contoso-demo.invalid from 198.51.100.180. Removing the grant restores isolation before fraud occurs.'
    ],
    fieldTable: [
      ['Operation', 'Exchange permission grant cmdlet', 'Add-MailboxPermission, Add-RecipientPermission'],
      ['AuditData.Parameters.Identity', 'Protected mailbox being delegated', 'Executive or finance shared mailbox'],
      ['AuditData.Parameters.User', 'Delegate receiving access', 'Unexpected or dormant user account'],
      ['AuditData.Parameters.AccessRights', 'Level of mailbox authority', 'FullAccess or SendAs'],
      ['AuditData.ClientIP', 'Originating administrator IP', 'Anomalous IP like 198.51.100.180']
    ],
    comparisonTitle: 'Valid Assistant Delegation vs. Rogue Grant',
    comparisonHeaders: ['Attribute', 'Executive Assistant Setup', 'Unauthorized Delegate'],
    comparisonRows: [
      ['HR Context', 'Documented EA reporting line', 'Unrelated or newly active account'],
      ['Request Ticket', 'Approved manager access request', 'No ticket or off-hours execution'],
      ['Scope', 'Calendar or scoped folder', 'FullAccess and SendAs combined']
    ],
    jsonTitle: 'Illustrative T1098 Delegation Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-13T10:19:08Z",\n  "Operation": "Add-MailboxPermission",\n  "UserId": "exch.ops@contoso-demo.invalid",\n  "ClientIP": "198.51.100.180",\n  "Parameters": [\n    { "Name": "Identity", "Value": "treasury@contoso-demo.invalid" },\n    { "Name": "User", "Value": "intern.test@contoso-demo.invalid" },\n    { "Name": "AccessRights", "Value": "FullAccess" }\n  ]\n}',
    jsonWalkthrough: [
      'Parameters expose Identity, trustee User, and FullAccess rights in one flat row after AuditVane processing.'
    ],
    commandTitle: 'Audit Mailbox Delegation Permissions',
    commandSample: 'Get-MailboxPermission -Identity "treasury@contoso-demo.invalid" | Where-Object { -not $_.IsInherited }\nGet-RecipientPermission -Identity "treasury@contoso-demo.invalid"',
    commandOutputTitle: 'Sample Delegation Output',
    commandOutputSample: 'User                              AccessRights\nintern.test@contoso-demo.invalid  {FullAccess}',
    triageSteps: [
      'Search flattened Purview logs for MailboxPermission and RecipientPermission operations.',
      'Validate every FullAccess, SendAs, and SendOnBehalf delegate against HR ownership.',
      'Remove unauthorized grants and revoke sessions for both target and trustee accounts.',
      'Check AV-001 rules, AV-008 forwarding, and AV-007 mail access logs for the same window.'
    ],
    verificationChecklist: [
      'Only approved trustees retain mailbox or SendAs delegation.',
      'Target and delegate account sessions are reviewed.',
      'Sent Items confirm zero unauthorized messages sent as the target.'
    ],
    pitfalls: [
      'Folder-level delegation granted via Outlook client does not appear in Get-MailboxPermission; inspect mailbox folder permissions too.'
    ],
    faqs: [
      { q: 'Does resetting the executive password remove delegate access?', a: 'No, another account holding FullAccess or SendAs retains access until explicitly stripped.' },
      { q: 'Which cmdlets should analysts check?', a: 'Review Add-MailboxPermission, Add-RecipientPermission, and Set-MailboxFolderPermission records.' },
      { q: 'How does AuditVane help with delegation logs?', a: 'AuditVane flattens Parameters into searchable columns for instant Identity, User, and AccessRights filtering.' }
    ]
  },
  {
    slug: 'mitre-t1098-003-cloud-roles-entra-audit',
    layoutVariant: 'hunting',
    seoTitle: 'MITRE T1098 Cloud Roles Audit Guide',
    title: 'MITRE ATT&CK T1098 Hunting Guide: Auditing Additional Cloud Roles in Entra ID',
    description: 'Hunt unauthorized Entra ID directory role grants, eligible PIM assignments, and role escalations correlated with AuditVane rules AV-011 and AV-004.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1098 cloud roles Entra audit',
    mitreId: 'T1098',
    relatedRules: ['AV-011', 'AV-004', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'Additional Cloud Roles (T1098) captures unauthorized assignment of Entra ID administrative roles to persist or escalate access. AuditVane rule AV-011 flags permanent role additions, eligible PIM grants, and role setting updates. Responders hunt AuditLogs for unapproved elevation paths, cross-check MFA updates (AV-004), remove rogue memberships, and enforce least-privilege Privileged Identity Management controls.',
    intro: [
      'Elevating a standard account to a directory role grants broad control across identities, Exchange, SharePoint, and logging under Persistence (T1098).',
      'Systematic hunting across permanent and eligible role grants prevents quiet privilege drift during or after security incidents.'
    ],
    deepDive: [
      'Entra AuditLogs record both direct assignments and Privileged Identity Management (PIM) activations; monitoring eligible additions catches staging before active admin usage begins.'
    ],
    scenario: [
      'A routine hunt catches an eligible role grant to helpdesk.alt@contoso-demo.invalid from 192.0.2.177 with no matching ticket. AV-011 elevates the event immediately, letting defenders strip the grant before activation.'
    ],
    fieldTable: [
      ['operationName', 'Directory role audit action', 'Add member to role, Add eligible member to role'],
      ['targetResources.displayName', 'Assigned role or user object', 'High-impact admin roles'],
      ['initiatedBy.user.userPrincipalName', 'Granting administrator', 'Verify legitimacy and session history'],
      ['modifiedProperties.newValue', 'Assignment metadata', 'Role name, permanent vs. eligible'],
      ['activityDateTime', 'UTC assignment timestamp', 'Off-hours or clustered after risk alert']
    ],
    comparisonTitle: 'Governance-Approved Role vs. Rogue Escalation',
    comparisonHeaders: ['Factor', 'Governed Assignment', 'Unauthorized Elevation'],
    comparisonRows: [
      ['Model', 'Time-bound PIM activation', 'Standing permanent role addition'],
      ['Account Hygiene', 'Dedicated cloud-only admin account', 'Standard mailbox user granted admin'],
      ['Justification', 'Valid ticket ID in audit details', 'Blank or generic justification string']
    ],
    jsonTitle: 'Illustrative T1098 Role Assignment Log',
    jsonSample: '{\n  "activityDateTime": "2026-12-13T22:09:15Z",\n  "operationName": "Add eligible member to role",\n  "initiatedBy": { "user": { "userPrincipalName": "priv.admin@contoso-demo.invalid", "ipAddress": "192.0.2.177" } },\n  "targetResources": [{ "userPrincipalName": "helpdesk.alt@contoso-demo.invalid", "displayName": "Exchange Administrator" }]\n}',
    jsonWalkthrough: [
      'Eligible role updates hit AV-011 directly, ensuring dormant escalation paths receive the same scrutiny as active permanent grants.'
    ],
    commandTitle: 'Hunt Cloud Role Escalations KQL',
    commandSample: 'AuditLogs\n| where OperationName has_any ("Add member to role","Add eligible member to role","Update role setting")\n| project ActivityDateTime, OperationName, InitiatedBy, TargetResources',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'OperationName                   Role\nAdd eligible member to role     Exchange Administrator',
    triageSteps: [
      'Filter AuditVane logs to AV-011 and inventory every active and eligible assignment.',
      'Confirm each assignment matches approved governance rosters and ticket IDs.',
      'Revoke unapproved roles and audit actions performed by the target account.',
      'Verify MFA posture (AV-004) and audit-log health (AV-012) immediately after cleanup.'
    ],
    verificationChecklist: [
      'Zero unapproved permanent or eligible directory roles remain.',
      'Privileged accounts enforce phishing-resistant MFA and PIM.',
      'Actions taken during any rogue elevation window are fully scoped.'
    ],
    pitfalls: [
      'Service principals can hold directory roles too; review app principals alongside human users when verifying privileged role rosters.'
    ],
    faqs: [
      { q: 'Does AV-011 flag eligible PIM assignments?', a: 'Yes, add eligible member to role triggers AV-011 identically to permanent additions.' },
      { q: 'Why separate admin accounts from daily email accounts?', a: 'Isolation stops phishing or BEC access on a mailbox from instantly yielding directory roles.' },
      { q: 'Which rule complements role hunting?', a: 'AV-012 helps verify an elevated account did not alter logging or eDiscovery policies.' }
    ]
  },
  {
    slug: 'mitre-t1098-005-device-registration-entra',
    layoutVariant: 'playbook',
    seoTitle: 'MITRE T1098 Device Registration Abuse',
    title: 'MITRE ATT&CK T1098 Playbook: Detecting Unauthorized Device Registration in Entra',
    description: 'Investigate rogue Entra ID device joins, registrations, and MFA-linked devices in AuditLogs using AuditVane rules AV-004, AV-006, and AV-009.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1098 device registration Entra',
    mitreId: 'T1098',
    relatedRules: ['AV-004', 'AV-006', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Unauthorized device registration (T1098) lets intruders enroll rogue endpoints into Entra ID to satisfy registered-device policies or maintain persistent tokens alongside rogue MFA methods. Responders monitor AuditLogs for Add device and Register device events paired with AV-004 security info changes, disable unknown device objects in Entra ID, revoke associated sessions, and tighten enrollment Conditional Access requirements.',
    intro: [
      'Enrolling a new device turns temporary account access into trusted endpoint persistence under Account Manipulation (T1098).',
      'Pairing device registration reviews with AV-004 MFA monitoring exposes attempts to bypass device-based trust controls.'
    ],
    deepDive: [
      'When an actor registers a device, Entra ID emits Add device or Update device events alongside trust type and ownership attributes, letting analysts spot unmanaged hosts joining outside corporate onboarding.'
    ],
    scenario: [
      'Account analyst.one@contoso-demo.invalid enrolls an unfamiliar OS device from 203.0.113.133 within ten minutes of a risky sign-in (AV-006) and MFA method update (AV-004). Disabling the device cuts off persistent access.'
    ],
    fieldTable: [
      ['operationName', 'Entra device lifecycle event', 'Add device, Register device'],
      ['targetResources.displayName', 'Hostname of enrolled device', 'Generic or unrecognized naming convention'],
      ['initiatedBy.user.userPrincipalName', 'Account joining the device', 'User with concurrent AV-004 or AV-006 hits'],
      ['initiatedBy.user.ipAddress', 'IP used during registration', 'External address like 203.0.113.133'],
      ['modifiedProperties', 'Trust and OS metadata', 'Unexpected OS or unmanaged ownership']
    ],
    comparisonTitle: 'Corporate Enrollment vs. Rogue Device Registration',
    comparisonHeaders: ['Signal', 'IT-Managed Endpoint', 'Unauthorized Device'],
    comparisonRows: [
      ['Naming Standard', 'Matches corporate asset convention', 'Random or generic workstation name'],
      ['Compliance', 'Intune-enrolled and compliant', 'Registered only without MDM enrollment'],
      ['User Confirmation', 'Asset issued via IT onboarding', 'User unaware of device registration']
    ],
    jsonTitle: 'Illustrative T1098 Device Registration Log',
    jsonSample: '{\n  "activityDateTime": "2026-12-14T12:04:55Z",\n  "operationName": "Add device",\n  "initiatedBy": { "user": { "userPrincipalName": "analyst.one@contoso-demo.invalid", "ipAddress": "203.0.113.133" } },\n  "targetResources": [{ "displayName": "DESKTOP-UNK9" }]\n}',
    jsonWalkthrough: [
      'Correlating this Add device record with AV-004 MFA changes and sign-in IPs confirms whether the endpoint belongs to corporate IT.'
    ],
    commandTitle: 'Audit Device Registration KQL',
    commandSample: 'AuditLogs\n| where OperationName in ("Add device","Register device","Update device")\n| project ActivityDateTime, OperationName, InitiatedBy, TargetResources',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'OperationName  Device        User\nAdd device     DESKTOP-UNK9  analyst.one@contoso-demo.invalid',
    triageSteps: [
      'Review device join events occurring near AV-004 MFA or AV-006 risk alerts.',
      'Check asset inventory and MDM compliance for the target hostname.',
      'Disable and remove unverified device objects inside Entra ID.',
      'Require compliant devices or stronger MFA to register new endpoints.'
    ],
    verificationChecklist: [
      'Unknown device objects are disabled in Entra ID.',
      'User sessions and unauthorized MFA methods are revoked.',
      'Device registration policy blocks unmanaged ad-hoc enrollment.'
    ],
    pitfalls: [
      'Deleting a rogue device without revoking user sessions or checking MFA registrations leaves alternate persistence paths intact.'
    ],
    faqs: [
      { q: 'Why pair device audits with AV-004?', a: 'Attackers frequently register a new device and a new MFA method during the same takeover window.' },
      { q: 'Should teams require MDM compliance for Conditional Access?', a: 'Requiring compliant devices prevents merely registered personal devices from meeting strict controls.' },
      { q: 'What is the safest containment action for an unknown device?', a: 'Disable the device object first to preserve forensic evidence before permanent deletion.' }
    ]
  },
  {
    slug: 'mitre-t1110-001-password-guessing-entra',
    layoutVariant: 'reference',
    seoTitle: 'MITRE T1110 Password Guessing Reference',
    title: 'MITRE ATT&CK T1110 Reference: Detecting Targeted Password Guessing in Entra ID',
    description: 'Reference guide for spotting targeted password guessing against Entra ID accounts using AV-006 risk telemetry, failure bursts, and legacy auth checks.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1110 password guessing Entra',
    mitreId: 'T1110',
    relatedRules: ['AV-006', 'AV-002', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Targeted password guessing under Brute Force (T1110) focuses repeated authentication attempts against a single Entra ID account from one or several source IPs. AuditVane rules AV-006 and AV-002 highlight credential failures, policy blocks, and legacy protocol targeting. Analysts distinguish lockout storms from valid logins, enforce smart lockout and Conditional Access controls, and rotate exposed passwords.',
    intro: [
      'Repeated login attempts directed at executives, service accounts, or publicly listed mailboxes create noisy Entra ID failure patterns under Credential Access (T1110).',
      'Grouping failed sign-ins by target account and client protocol separates misconfigured apps from active password guessing.'
    ],
    deepDive: [
      'In Entra SigninLogs, targeted guessing manifests as concentrated invalid-credential failures against one UPN across short intervals, often targeting legacy clients where interactive MFA prompts do not trigger.'
    ],
    scenario: [
      'CFO account cfo.office@contoso-demo.invalid absorbs dozens of failed logins from 198.51.100.204 within 20 minutes. AV-006 surfaces the failure spike so defenders confirm zero successful sessions and tighten block rules.'
    ],
    fieldTable: [
      ['userPrincipalName', 'Targeted account identifier', 'Repeated hits on one high-value UPN'],
      ['ipAddress', 'Source IP generating failures', 'External host like 198.51.100.204'],
      ['status.errorCode', 'Entra sign-in failure state', 'Invalid credential or lockout status'],
      ['clientAppUsed', 'Protocol targeted by attempts', 'Legacy auth triggers AV-002'],
      ['createdDateTime', 'Attempt timestamp series', 'Tightly clustered repeat failures']
    ],
    comparisonTitle: 'Cached Credential Issue vs. Password Guessing',
    comparisonHeaders: ['Indicator', 'Stale Cached App', 'Targeted Guessing'],
    comparisonRows: [
      ['Source IP', 'User corporate or home IP', 'Unfamiliar external or rotating IPs'],
      ['Client App', 'Consistent enterprise app', 'Legacy mail or mixed automated tools'],
      ['Schedule', 'Periodic retry interval', 'Irregular burst targeting key accounts']
    ],
    jsonTitle: 'Illustrative T1110 Failure Summary',
    jsonSample: '{\n  "userPrincipalName": "cfo.office@contoso-demo.invalid",\n  "ipAddress": "198.51.100.204",\n  "clientAppUsed": "Authenticated SMTP",\n  "failureCount": 42,\n  "status": { "errorCode": 50126 }\n}',
    jsonWalkthrough: [
      'Pairing legacy protocol metadata with concentrated failures flags targeted guessing immediately via AV-002 and AV-006.'
    ],
    commandTitle: 'Targeted Guessing Detection KQL',
    commandSample: 'SigninLogs\n| where ResultType != 0\n| summarize Attempts=count(), IPs=dcount(IPAddress) by UserPrincipalName, bin(TimeGenerated, 1h)\n| where Attempts >= 10',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'UserPrincipalName               Attempts  IPs\ncfo.office@contoso-demo.invalid 42        1',
    triageSteps: [
      'Filter AV-006 alerts for high failure counts concentrated on individual accounts.',
      'Confirm whether any successful sign-in occurred from the attacking IP range.',
      'Verify legacy authentication is blocked on targeted accounts via AV-002 checks.',
      'Notify users experiencing lockout noise and review MFA enforcement.'
    ],
    verificationChecklist: [
      'Zero unauthorized successful authentications match the guessing IP.',
      'Entra smart lockout thresholds protect high-value accounts.',
      'Legacy auth protocols are disabled tenant-wide.'
    ],
    pitfalls: [
      'Focusing exclusively on interactive SigninLogs misses non-interactive or legacy auth attempts recorded under separate Entra log streams.'
    ],
    faqs: [
      { q: 'Does Entra Smart Lockout block guessing automatically?', a: 'Yes, it distinguishes unfamiliar IPs to throttle attackers while limiting disruption to real users.' },
      { q: 'Should teams reset passwords after blocked attempts?', a: 'Only if a valid credential match occurred or MFA prompts indicate the password is already known.' },
      { q: 'Which AuditVane rules help investigate guessing?', a: 'AV-006 tracks failure and risk events, AV-002 marks legacy targets, and AV-009 tracks IP spread.' }
    ]
  },
  {
    slug: 'mitre-t1110-003-password-spraying-entra',
    layoutVariant: 'walkthrough',
    seoTitle: 'MITRE T1110 Password Spraying Guide',
    title: 'MITRE ATT&CK T1110 Walkthrough: Hunting Password Spraying Across Entra ID',
    description: 'Walk through low-and-slow password spraying hunts across Entra ID sign-in logs using unique-user counts per IP and AuditVane rules AV-006 and AV-002.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1110 password spraying Entra',
    mitreId: 'T1110',
    relatedRules: ['AV-006', 'AV-002', 'AV-003'],
    readTime: '7 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Password spraying under Brute Force (T1110) avoids account lockouts by testing a small number of common passwords across many Entra ID usernames from one or rotating IPs. Defenders hunt distinct target user counts per source IP, client app, and user-agent—correlating AV-006, AV-002, and AV-003 hits—then isolate any matching successful login for immediate containment.',
    intro: [
      'Unlike single-account guessing, horizontal spraying distributes attempts across an entire directory so individual lockouts never trigger.',
      'This walkthrough aggregates SigninLogs by source IP and client signature to uncover wide sprays hiding in routine traffic.'
    ],
    deepDive: [
      'Sprays typically show high distinct UPN counts per IP, uniform user-agent strings, and low per-user failure rates—occasionally producing one successful hit buried among hundreds of denials.'
    ],
    scenario: [
      'Source IP 192.0.2.230 touches 28 distinct accounts at contoso-demo.invalid over 30 minutes using a scripted client. AV-003 and AV-006 surface the pattern, letting defenders pinpoint one account requiring an immediate password reset.'
    ],
    fieldTable: [
      ['ipAddress', 'Spraying source IP address', 'Single IP touching many distinct UPNs'],
      ['distinct UPN count', 'Accounts targeted per window', 'High fan-out with low per-user retries'],
      ['userAgent', 'Client software header', 'Scripted library matches AV-003'],
      ['clientAppUsed', 'Protocol targeted across users', 'Legacy apps trigger AV-002'],
      ['status.errorCode', 'Per-attempt outcome value', 'Success amid denials marks breach']
    ],
    comparisonTitle: 'Corporate NAT Egress vs. Password Spraying',
    comparisonHeaders: ['Trait', 'Office NAT Gateway', 'Horizontal Spray'],
    comparisonRows: [
      ['Failure Rate', 'Mostly successes, rare typo', 'Predominantly failures across directory'],
      ['Client Software', 'Diverse managed browsers', 'Uniform legacy or scripted client'],
      ['Timing', 'Workday interactive logins', 'Even spacing across unrelated departments']
    ],
    jsonTitle: 'Illustrative T1110 Spray Aggregation',
    jsonSample: '{\n  "ipAddress": "192.0.2.230",\n  "distinctUsers": 28,\n  "failedAttempts": 27,\n  "successfulAttempts": 1,\n  "userAgent": "python-requests/2.32.0"\n}',
    jsonWalkthrough: [
      'A single success hidden inside 27 failures signals a valid password match requiring urgent verification of the succeeding account.'
    ],
    commandTitle: 'Password Spraying Fan-Out KQL',
    commandSample: 'SigninLogs\n| where ResultType != 0\n| summarize Users=dcount(UserPrincipalName), Attempts=count() by IPAddress, UserAgent, bin(TimeGenerated, 1h)\n| where Users >= 5',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'IPAddress     Users  Attempts  UserAgent\n192.0.2.230   28     27        python-requests/2.32.0',
    triageSteps: [
      'Aggregate AV-006 failures by source IP and count distinct target usernames.',
      'Check if any successful login or MFA challenge originated from the spraying IP.',
      'Reset passwords and revoke sessions for any account showing valid credential hits.',
      'Harden password policies with banned-password lists and block legacy protocols.'
    ],
    verificationChecklist: [
      'Any account authenticating from the spraying IP is rotated and audited.',
      'Scripted user-agents from unauthorized IPs are isolated across logs.',
      'Tenant banned-password protection and MFA enforcement are confirmed active.'
    ],
    pitfalls: [
      'Filtering only by high failure count per user completely misses slow horizontal spraying; always measure distinct accounts targeted per IP and user-agent.'
    ],
    faqs: [
      { q: 'Why do attackers prefer horizontal spraying?', a: 'Testing few passwords per account keeps individual lockout counters silent.' },
      { q: 'What is the highest-priority result in a spray hunt?', a: 'Any successful authentication or MFA prompt confirming a guessed password worked.' },
      { q: 'Which AuditVane rule flags scripted spray clients?', a: 'AV-003 flags programmatic user-agents such as python-requests or curl.' }
    ]
  },
  {
    slug: 'mitre-t1110-004-credential-stuffing-entra',
    layoutVariant: 'hunting',
    seoTitle: 'MITRE T1110 Credential Stuffing Hunt',
    title: 'MITRE ATT&CK T1110 Hunting Guide: Credential Stuffing Patterns in Entra ID',
    description: 'Hunt automated credential stuffing across dispersed IPs in Entra ID logs using AV-006 risk flags, AV-009 multi-IP correlation, and protocol checks.',
    pillar: 'mitre-ir-playbooks',
    pillarLabel: 'MITRE ATT&CK & IR Playbooks',
    primaryKeyword: 'MITRE T1110 credential stuffing Entra',
    mitreId: 'T1110',
    relatedRules: ['AV-006', 'AV-009', 'AV-002'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Credential stuffing under Brute Force (T1110) replays leaked username-and-password pairs from external breaches across dispersed IPs against Entra ID. Because IPs rotate rapidly, defenders correlate user-agent clusters, legacy auth attempts (AV-002), identity risk warnings (AV-006), and multi-IP spreads (AV-009) rather than relying on single-IP blocks alone, prioritizing accounts with reused passwords for reset and MFA hardening.',
    intro: [
      'Distributed credential stuffing spreads traffic across proxy pools so simple IP rate limits rarely catch campaigns under Credential Access (T1110).',
      'Hunting client patterns and leaked-credential risk signals surfaces exposed employee passwords before account takeover follows.'
    ],
    deepDive: [
      'Entra Identity Protection flags leaked-credential hits in risk reasons while distributed stuffing leaves repeated invalid-credential events across diverse geographies targeting identical client app strings.'
    ],
    scenario: [
      'Six employee accounts at contoso-demo.invalid experience single login attempts from rotating addresses including 203.0.113.218 and 198.51.100.199 with matching legacy client tags. AV-006 and AV-002 highlight one success requiring rapid containment.'
    ],
    fieldTable: [
      ['riskEventTypes', 'Identity Protection detection label', 'Leaked credentials signal when licensed'],
      ['ipAddress', 'Rotating external source IP', 'Diverse ASNs with single hits each'],
      ['userAgent', 'Shared client string across IPs', 'Identical outdated browser or library'],
      ['clientAppUsed', 'Entry protocol attempted', 'Legacy auth apps trigger AV-002'],
      ['status.errorCode', 'Outcome per pair tested', 'Success confirms password reuse']
    ],
    comparisonTitle: 'Password Spraying vs. Credential Stuffing',
    comparisonHeaders: ['Trait', 'Horizontal Spray', 'Credential Stuffing'],
    comparisonRows: [
      ['Password Source', 'Common seasonal guesses', 'Third-party breach pair lists'],
      ['IP Diversity', 'Often single or few hosts', 'Broad rotating proxy distribution'],
      ['Hit Rate', 'Low unless weak passwords exist', 'Higher against password-reusing users']
    ],
    jsonTitle: 'Illustrative T1110 Stuffing Event',
    jsonSample: '{\n  "createdDateTime": "2026-12-15T06:12:33Z",\n  "userPrincipalName": "ops.two@contoso-demo.invalid",\n  "ipAddress": "203.0.113.218",\n  "clientAppUsed": "Other clients",\n  "riskLevelDuringSignIn": "high",\n  "status": { "errorCode": 50074 }\n}',
    jsonWalkthrough: [
      'An MFA challenge error combined with high risk and Other clients shows the password matched before MFA intercepted interactive sign-in.'
    ],
    commandTitle: 'Distributed Stuffing Hunt KQL',
    commandSample: 'SigninLogs\n| summarize DistinctIPs=dcount(IPAddress), Users=dcount(UserPrincipalName) by ClientAppUsed, UserAgent, bin(TimeGenerated, 1h)\n| where Users >= 5 and DistinctIPs >= 5',
    commandOutputTitle: 'Sample KQL Output',
    commandOutputSample: 'ClientAppUsed   DistinctIPs  Users\nOther clients   14           12',
    triageSteps: [
      'Cluster AV-006 alerts by clientAppUsed and userAgent across dispersed IP addresses.',
      'Prioritize any account triggering MFA challenges or successful logins from unexpected IPs.',
      'Reset passwords for users displaying confirmed credential matches.',
      'Enforce phishing-resistant MFA and block legacy clients via Conditional Access.'
    ],
    verificationChecklist: [
      'Accounts with leaked-credential hits have rotated unique passwords.',
      'MFA is enforced across every interactive and cloud app flow.',
      'Legacy client apps remain blocked tenant-wide.'
    ],
    pitfalls: [
      'Relying strictly on per-IP failure thresholds overlooks distributed stuffing completely; cluster by client app, user-agent, and MFA challenge outcomes instead.'
    ],
    faqs: [
      { q: 'Why does an MFA challenge indicate urgency?', a: 'It confirms the supplied password was valid even when MFA halted session creation.' },
      { q: 'How do defenders reduce stuffing impact?', a: 'Enforce MFA, disable legacy protocols, and educate users against reusing corporate passwords externally.' },
      { q: 'Which AuditVane rules surface stuffing signals?', a: 'AV-006 flags risk and MFA friction, AV-002 marks legacy clients, and AV-009 marks multi-IP spread.' }
    ]
  }
];

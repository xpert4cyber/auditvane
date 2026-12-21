export const PILLAR_4_EXT_B = [
  {
    slug: 'update-stsrefreshtokenvalidfrom-audit-logs',
    layoutVariant: 'reference',
    seoTitle: 'Update StsRefreshTokenValidFrom Audit Logs',
    title: 'Auditing Update StsRefreshTokenValidFrom Token Revocation Events',
    description: 'Interpret Entra ID Update StsRefreshTokenValidFrom logs to verify session revocation during IR and catch unexpected mass sign-outs.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Update StsRefreshTokenValidFrom Entra',
    mitreId: 'TA0006 / T1550',
    relatedRules: ['AV-006', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'Entra ID logs "Update StsRefreshTokenValidFrom" whenever an administrator or automated workflow revokes a user’s refresh tokens by advancing the validity timestamp. Responders use this event as proof that session revocation fired during incident containment, while unexpected spikes help identify bulk account lockouts or misconfigured automation.',
    intro: [
      'When SOC responders run `Revoke-MgUserSignInSession` or click Revoke Sessions in the Entra portal, the directory updates the user’s `StsRefreshTokensValidFrom` timestamp rather than deleting individual tokens.',
      'Monitoring this audit event confirms containment occurred at an exact UTC second while flagging unexpected tenant-wide revocations.'
    ],
    deepDive: [
      'Remember that advancing `StsRefreshTokensValidFrom` invalidates refresh tokens upon reuse, though short-lived access tokens may persist until expiry unless Continuous Access Evaluation (CAE) triggers immediate revocation.'
    ],
    scenario: [
      'After suspecting session exposure on `cfo@contoso-demo.invalid`, `soc.responder@contoso-demo.invalid` revoked sessions from `192.0.2.40`. AuditVane verified the `Update StsRefreshTokenValidFrom` timestamp preceded subsequent re-authentication checks.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Session validity timestamp update', 'Update StsRefreshTokenValidFrom'],
      ['StsRefreshTokensValidFrom', 'UTC revocation cutoff timestamp', 'Confirm newer than suspicious sign-in'],
      ['initiatedBy', 'Admin, system, or user actor', 'Matches authorized IR responder'],
      ['targetResources.userPrincipalName', 'Account whose tokens revoked', 'Verify exact impacted user'],
      ['CAE alignment', 'Immediate token revocation support', 'Pairs cleanly with Entra CAE apps']
    ],
    comparisonTitle: 'Refresh Token Revocation vs. OAuth Grant Removal',
    comparisonHeaders: ['Action', 'What It Revokes', 'What Remains Active'],
    comparisonRows: [
      ['Revoke Sessions', 'User refresh tokens & CAE sessions', 'App-only roles & OAuth2PermissionGrants'],
      ['Password Reset', 'Old password credential', 'Some existing tokens until timestamp bump'],
      ['Combined IR Step', 'Sessions, password, & rogue grants', 'Verify sign-in logs post-containment']
    ],
    jsonTitle: 'Sample Update StsRefreshTokenValidFrom Audit Record',
    jsonSample: '{\n  "id": "dir-audit-2026",\n  "activityDateTime": "2026-12-06T12:15:04Z",\n  "activityDisplayName": "Update StsRefreshTokenValidFrom",\n  "category": "UserManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "soc.responder@contoso-demo.invalid", "ipAddress": "192.0.2.40" } },\n  "targetResources": [{ "type": "User", "userPrincipalName": "cfo@contoso-demo.invalid", "modifiedProperties": [{ "displayName": "StsRefreshTokensValidFrom", "newValue": "2026-12-06T12:15:04Z" }] }]\n}',
    jsonWalkthrough: [
      'The updated `StsRefreshTokensValidFrom` timestamp establishes an exact forensic boundary for validating subsequent token rejections.'
    ],
    commandTitle: 'Verify Session Revocation Events in KQL',
    commandSample: 'AuditLogs\n| where OperationName == "Update StsRefreshTokenValidFrom"\n| project TimeGenerated, InitiatedBy, TargetUser=TargetResources[0].userPrincipalName, Result',
    commandOutputTitle: 'Sample Revocation Timeline',
    commandOutputSample: 'TimeGenerated        TargetUser               Result  InitiatedBy\n-------------        ----------               ------  -----------\n2026-12-06T12:15:04Z cfo@contoso-demo.invalid success soc.responder@contoso-demo.invalid',
    triageSteps: [
      'Confirm `Update StsRefreshTokenValidFrom` logged `success` for every impacted user.',
      'Compare the timestamp against the latest suspicious sign-in event.',
      'Review `SigninLogs` afterward for fresh interactive MFA prompts or blocked refreshes.',
      'Audit separate OAuth grants and registered MFA factors before closing.'
    ],
    verificationChecklist: [
      'Revocation timestamp confirmed newer than the last anomalous session.',
      'Password reset and unauthorized MFA methods removed.',
      'Rogue OAuth grants reviewed separately.'
    ],
    pitfalls: [
      'Do not rely on `Update StsRefreshTokenValidFrom` alone to stop an approved daemon application holding its own App Role Assignment.'
    ],
    faqs: [
      { q: 'What triggers Update StsRefreshTokenValidFrom automatically?', a: 'Password resets, Risky User remediation, and explicit Revoke Session commands.' },
      { q: 'Does it log out non-CAE apps instantly?', a: 'Existing short-lived access tokens may run until expiry before refresh fails.' },
      { q: 'Can this event spike during legitimate automation?', a: 'Yes, Identity Protection policies or bulk offboarding scripts can emit bursts.' }
    ]
  },
  {
    slug: 'change-user-password-entra-audit-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'Change User Password Entra Audit Forensics',
    title: 'Investigating Change User Password Events in Entra Audit Logs',
    description: 'Analyze Entra ID Change user password audit records to separate routine self-service updates from anomalous credential changes in reviews.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Change user password Entra audit',
    mitreId: 'TA0006 / T1098',
    relatedRules: ['AV-011', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-06',
    updated: '2026-12-09',
    directAnswer: 'The "Change user password" audit record logs user-initiated password updates in Microsoft Entra ID, distinct from administrator-driven "Reset user password" events. Correlating initiating IP addresses, sign-in risk, and preceding security-info changes helps defenders confirm whether an employee voluntarily updated credentials or an unauthorized session rotated them.',
    intro: [
      'Most password rotations are benign, so separating routine hygiene from suspicious account modification requires context. Entra distinguishes self-initiated `Change user password` from helpdesk `Reset user password`.',
      'Pairing password changes with sign-in geolocation and MFA registration telemetry surfaces anomalies quickly without noisy false positives.'
    ],
    deepDive: [
      'Investigate `Change user password` records occurring immediately after unfamiliar country sign-ins, risk detections, or `User registered security info` mutations. Also confirm `StsRefreshTokenValidFrom` updated cleanly.'
    ],
    scenario: [
      'A sequence correlation flagged `Change user password` for `billing@contoso-demo.invalid` from `198.51.100.62`, ten minutes after a high-risk sign-in alert. Helpdesk verified the user had not requested a change, triggering immediate containment.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Self-service password update', 'Change user password after risky login'],
      ['initiatedBy.user.ipAddress', 'Source IP submitting change', 'Unfamiliar ASN or geo-velocity hop'],
      ['result', 'Completion verdict', 'Repeated failures or unexpected success'],
      ['Paired MFA edit', 'Nearby security-info update', 'Tight cluster signals account takeover'],
      ['targetResources', 'Impacted user account', 'Finance, HR, or privileged role holder']
    ],
    comparisonTitle: 'Change User Password vs. Reset User Password',
    comparisonHeaders: ['Event Name', 'Typical Initiator', 'Key Investigation Focus'],
    comparisonRows: [
      ['Change user password', 'The user themselves', 'Session IP & preceding sign-in risk'],
      ['Reset user password', 'Helpdesk / IAM admin or SSPR', 'Verify caller identity & admin auth'],
      ['Update StsRefreshTokenValidFrom', 'System post-change', 'Confirms refresh token cutoff']
    ],
    jsonTitle: 'Sample Change User Password Record',
    jsonSample: '{\n  "id": "dir-audit-2027",\n  "activityDateTime": "2026-12-06T15:08:29Z",\n  "activityDisplayName": "Change user password",\n  "category": "UserManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "billing@contoso-demo.invalid", "ipAddress": "198.51.100.62" } },\n  "targetResources": [{ "type": "User", "userPrincipalName": "billing@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Correlate `initiatedBy.user.ipAddress` (`198.51.100.62`) directly against the user’s 7-day Entra sign-in baseline in AuditVane.'
    ],
    commandTitle: 'Correlate Password Changes with Risky Sign-Ins',
    commandSample: 'AuditLogs\n| where OperationName in ("Change user password", "Reset user password")\n| project TimeGenerated, OperationName, InitiatedBy, TargetUser=TargetResources[0].userPrincipalName, Result',
    commandOutputTitle: 'Sample Password Event Output',
    commandOutputSample: 'TimeGenerated        OperationName        TargetUser                   Result\n-------------        -------------        ----------                   ------\n2026-12-06T15:08:29Z Change user password billing@contoso-demo.invalid success',
    triageSteps: [
      'Compare the event source IP and device against the user’s recent sign-in history.',
      'Check for preceding MFA registration or risky sign-in alerts within 24 hours.',
      'Confirm directly with the employee via an out-of-band corporate channel.',
      'If unauthorized, force reset, revoke sessions, and audit mailbox/OAuth changes.'
    ],
    verificationChecklist: [
      'Password update verified with the legitimate account owner.',
      'Security info and registered MFA methods audited.',
      'No unauthorized inbox rules or OAuth grants added post-change.'
    ],
    pitfalls: [
      'Hybrid environments using Password Writeback emit paired on-premises and cloud events; deduplicate timestamps carefully.'
    ],
    faqs: [
      { q: 'Does Change user password trigger AuditVane AV-011?', a: 'AV-011 flags Reset user password and role changes; correlate Change user password alongside AV-004 and AV-009.' },
      { q: 'Why inspect failed Change user password records?', a: 'Repeated failures can indicate policy rejections or unauthorized attempts.' },
      { q: 'Does changing a password expire app-only OAuth tokens?', a: 'No; third-party OAuth grants require separate inspection.' }
    ]
  },
  {
    slug: 'disable-enable-account-dormant-abuse-logs',
    layoutVariant: 'hunting',
    seoTitle: 'Disable Enable Account Dormant Abuse Logs',
    title: 'Hunting Disable and Enable Account Events on Dormant Entra Identities',
    description: 'Detect unexpected reactivation of dormant or offboarded Entra ID users by tracking Disable account and Enable account audit logs.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Enable account Disable account Entra',
    mitreId: 'TA0003 / T1078',
    relatedRules: ['AV-011', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'Entra ID logs "Disable account" and "Enable account" whenever an identity’s sign-in status toggles via portal, Graph, or hybrid sync. Reactivating a dormant, contractor, or offboarded employee account without an HR ticket raises high risk—especially when followed quickly by MFA edits, password resets, or elevated role assignments.',
    intro: [
      'Dormant and formerly disabled accounts are often overlooked by access monitoring teams. Re-enabling one bypasses the attention triggered by creating a brand-new user.',
      'Correlating `Enable account` against HR lifecycle records provides clean, high-signal visibility into unauthorized identity resurrection.'
    ],
    deepDive: [
      'Check `AccountEnabled` transitions inside `modifiedProperties` or dedicated `Enable account` operations. Highlight re-enablement of accounts disabled for more than 30 days or tied to terminated personnel.'
    ],
    scenario: [
      'SOC telemetry caught `Enable account` reactivating `former.contractor@contoso-demo.invalid` from `203.0.113.112` via `helpdesk.temp@contoso-demo.invalid`. HR confirmed the contract ended months earlier, prompting immediate re-disablement and ticket review.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Account sign-in state toggle', 'Enable account on dormant identity'],
      ['targetResources.userPrincipalName', 'Re-enabled account UPN', 'Terminated, seasonal, or service account'],
      ['initiatedBy', 'Admin or sync service', 'Unexpected non-lifecycle operator'],
      ['Dormancy duration', 'Time since previous Disable event', 'Long inactive window before reactivation'],
      ['Follow-on changes', 'Password/MFA edits post-enable', 'Immediate credential reset after toggle']
    ],
    comparisonTitle: 'Planned Rehire Enablement vs. Suspicious Reactivation',
    comparisonHeaders: ['Check', 'Authorized Rehire / Return', 'Suspicious Re-Enablement'],
    comparisonRows: [
      ['HR Status', 'Active rehire or leave-return ticket', 'Terminated with no HR record'],
      ['Initiator', 'Automated IAM provisioning pipeline', 'Manual off-hours admin click'],
      ['Post-Enable Flow', 'Standard onboarding MFA enrollment', 'Immediate sensitive resource access']
    ],
    jsonTitle: 'Sample Enable Account Directory Audit Event',
    jsonSample: '{\n  "id": "dir-audit-2028",\n  "activityDateTime": "2026-12-07T01:44:10Z",\n  "activityDisplayName": "Enable account",\n  "category": "UserManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "helpdesk.temp@contoso-demo.invalid", "ipAddress": "203.0.113.112" } },\n  "targetResources": [{ "type": "User", "userPrincipalName": "former.contractor@contoso-demo.invalid", "modifiedProperties": [{ "displayName": "AccountEnabled", "oldValue": "[false]", "newValue": "[true]" }] }]\n}',
    jsonWalkthrough: [
      'Flagging `AccountEnabled` shifting from `false` to `true` catches both explicit `Enable account` and generic `Update user` toggle paths.'
    ],
    commandTitle: 'Hunt Account Enable/Disable Events in KQL',
    commandSample: 'AuditLogs\n| where OperationName in ("Enable account", "Disable account")\n| project TimeGenerated, OperationName, InitiatedBy, TargetUser=TargetResources[0].userPrincipalName, Result',
    commandOutputTitle: 'Sample Account Status Toggle Output',
    commandOutputSample: 'TimeGenerated        OperationName  TargetUser                             Result\n-------------        -------------  ----------                             ------\n2026-12-07T01:44:10Z Enable account former.contractor@contoso-demo.invalid success',
    triageSteps: [
      'Verify the reactivated account against active HR or contractor management records.',
      'Check if password resets or MFA changes followed `Enable account`.',
      'Audit `SigninLogs` for successful authentications during the enabled window.',
      'Disable unauthorized reactivated accounts and revoke active sessions.'
    ],
    verificationChecklist: [
      'Dormant account confirmed disabled and removed from privileged groups.',
      'No lingering OAuth grants or tokens active under the account.',
      'Automated lifecycle reconciliation reviewed for stale identities.'
    ],
    pitfalls: [
      'Entra Connect Sync updates can emit `Enable account` when Active Directory attributes change; distinguish sync service principal actors from manual admins.'
    ],
    faqs: [
      { q: 'Does disabling an account stop OAuth apps consented by it?', a: 'No; remove separate delegated grants or app assignments if compromised.' },
      { q: 'Why keep an eye on Disable account too?', a: 'Unexpected disablement of SOC or admin accounts can indicate operational disruption.' },
      { q: 'Can conditional access block sign-ins even when enabled?', a: 'Yes, though disabling unused accounts remains a core least-privilege control.' }
    ]
  },
  {
    slug: 'delete-restore-user-soft-delete-abuse-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'Delete Restore User Soft-Delete Abuse Logs',
    title: 'Auditing Delete User and Restore User Events in Entra ID Logs',
    description: 'Track Entra ID Delete user and Restore user audit logs to spot unauthorized account purging or soft-deleted identity restoration.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Restore user Delete user Entra logs',
    mitreId: 'TA0005 / T1531',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-10',
    directAnswer: 'Entra ID retains deleted user objects for 30 days in a soft-deleted state, emitting "Delete user" on removal and "Restore user" on recovery. Auditing both events catches unauthorized restoration of former employee accounts alongside disruptive or premature deletion of active security and executive identities.',
    intro: [
      'Offboarded accounts sit inside Entra ID’s recycle bin for 30 days before permanent purge. Restoring an account silently recovers its UPN and historical metadata, creating a subtle persistence path if unmonitored.',
      'Conversely, sudden `Delete user` operations targeting administrators or SOC operators create immediate availability risk.'
    ],
    deepDive: [
      'Correlate `Restore user` events with HR rehire tickets and monitor whether restored accounts immediately regain group memberships, mailbox access, or license assignments.'
    ],
    scenario: [
      'An alert caught `Restore user` recovering `ex.finance@contoso-demo.invalid` via `iam.operator@contoso-demo.invalid` from `192.0.2.133` 18 days after offboarding. Verification halted license assignment and flagged the operator session for audit.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Soft-delete or recovery action', 'Restore user or bulk Delete user'],
      ['targetResources.userPrincipalName', 'Affected identity UPN', 'Former employee or active admin'],
      ['initiatedBy', 'Operator or sync actor', 'Outside approved offboarding pipeline'],
      ['30-day recovery state', 'Soft-delete window', 'Enables audit and rollback before purge'],
      ['Follow-on license/role', 'Post-restore entitlements', 'Check group/role reassignment immediately']
    ],
    comparisonTitle: 'Routine Offboarding vs. Anomalous Restore Pattern',
    comparisonHeaders: ['Factor', 'Expected Lifecycle', 'High-Risk Anomaly'],
    comparisonRows: [
      ['Delete Trigger', 'Scheduled HR termination workflow', 'Unscheduled removal of active admin'],
      ['Restore Trigger', 'Documented rehire or accidental delete', 'No ticket for departed employee'],
      ['Post-Restore Actions', 'Standard clean MFA enrollment', 'Immediate sensitive file/mail access']
    ],
    jsonTitle: 'Sample Restore User Directory Audit Record',
    jsonSample: '{\n  "id": "dir-audit-2029",\n  "activityDateTime": "2026-12-07T20:14:22Z",\n  "activityDisplayName": "Restore user",\n  "category": "UserManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "iam.operator@contoso-demo.invalid", "ipAddress": "192.0.2.133" } },\n  "targetResources": [{ "type": "User", "userPrincipalName": "ex.finance@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Pair every `Restore user` event with an audit of recent `Delete user` records and HR status verification.'
    ],
    commandTitle: 'Audit Delete and Restore User Events via Graph',
    commandSample: 'AuditLogs\n| where OperationName in ("Delete user", "Restore user")\n| project TimeGenerated, OperationName, InitiatedBy, TargetUser=TargetResources[0].userPrincipalName, Result\n\nGet-MgDirectoryDeletedItemAsUser | Select-Object DisplayName, UserPrincipalName, DeletedDateTime',
    commandOutputTitle: 'Sample Deleted User Check',
    commandOutputSample: 'TimeGenerated        OperationName TargetUser                       Result\n-------------        ------------- ----------                       ------\n2026-12-07T20:14:22Z Restore user  ex.finance@contoso-demo.invalid  success',
    triageSteps: [
      'Verify every `Restore user` event against HR and IT service tickets.',
      'Check for unexpected bursts of `Delete user` indicating sabotage or sync errors.',
      'Audit post-restore password resets, MFA additions, and sign-in logs.',
      'Re-delete or disable unapproved restored accounts promptly.'
    ],
    verificationChecklist: [
      'Unauthorized restored account removed and sessions revoked.',
      'Active admin accounts confirmed safe from unintended deletion.',
      'Automated alert rules configured for `Restore user` and bulk deletions.'
    ],
    pitfalls: [
      'Permanent deletion (`HardDelete` on directory objects) clears recycle bin recovery immediately; monitor hard-delete events separately.'
    ],
    faqs: [
      { q: 'How long do soft-deleted users stay recoverable?', a: '30 days unless permanently purged earlier.' },
      { q: 'Do restored users automatically regain all roles?', a: 'Some metadata restores while privileged role assignments should be re-verified explicitly.' },
      { q: 'Can Entra Connect Sync trigger Delete/Restore?', a: 'Yes, moving accounts in/out of synced OUs emits these logs under the sync service principal.' }
    ]
  },
  {
    slug: 'invite-external-user-b2b-persistence-entra',
    layoutVariant: 'playbook',
    seoTitle: 'Invite External User B2B Persistence Hunt',
    title: 'Monitoring Invite External User Events for B2B Persistence Risks',
    description: 'Audit Entra ID Invite external user records to catch unapproved guest domains, excessive invitations, and privileged guest onboarding.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Invite external user Entra audit',
    mitreId: 'TA0003 / T1136',
    relatedRules: ['AV-011', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'The "Invite external user" audit log records every Microsoft Entra B2B guest invitation generated inside the tenant. Monitoring invited email domains, inviting users, and subsequent group or role grants helps defenders prevent unapproved external collaborators—especially personal webmail addresses—from gaining persistent access to SharePoint, Teams, or directory applications.',
    intro: [
      'B2B guest accounts enable seamless collaboration with vendors and partners, yet loose invitation settings allow anyone to invite external email addresses into tenant directories.',
      'Reviewing `Invite external user` logs focuses attention on unexpected domains and high-volume invitation bursts.'
    ],
    deepDive: [
      'Compare invited email domains against approved vendor lists and flag consumer email providers (free webmail) receiving invitations to sensitive Teams or security groups.'
    ],
    scenario: [
      'Audit review flagged `Invite external user` sent to `contractor.personal@example.org` by `project.mgr@contoso-demo.invalid` from `198.51.100.161`, followed quickly by SharePoint team membership. Governance review removed the unapproved consumer address and enforced domain allowlists.'
    ],
    fieldTable: [
      ['activityDisplayName', 'B2B guest invitation sent', 'Invite external user to unapproved domain'],
      ['targetResources.userPrincipalName', 'Invited external UPN (#EXT#)', 'Personal webmail or lookalike partner'],
      ['invitedUserEmailAddress', 'Destination email address', 'Outside approved vendor allowlist'],
      ['initiatedBy', 'Inviting employee or app', 'Burst of invites from one account'],
      ['Post-invite group/role', 'Resources assigned to guest', 'Access to sensitive sites or admin roles']
    ],
    comparisonTitle: 'Governed Vendor Invite vs. Risky Guest Invitation',
    comparisonHeaders: ['Factor', 'Approved B2B Vendor', 'Risky External Guest'],
    comparisonRows: [
      ['Domain', 'Vetted corporate partner DNS', 'Consumer webmail or unknown domain'],
      ['Policy Scope', 'Restricted to Guest Inviter role', 'Self-service invite by any user'],
      ['Review Cycle', 'Automated access review expiry', 'Permanent unreviewed directory account']
    ],
    jsonTitle: 'Sample Invite External User Audit Payload',
    jsonSample: '{\n  "id": "dir-audit-2030",\n  "activityDateTime": "2026-12-08T14:22:18Z",\n  "activityDisplayName": "Invite external user",\n  "category": "UserManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "project.mgr@contoso-demo.invalid", "ipAddress": "198.51.100.161" } },\n  "targetResources": [{ "type": "User", "userPrincipalName": "contractor.personal_example.org#EXT#@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Watch the `#EXT#` suffix and external email domain to track B2B accounts cleanly across Entra and SharePoint logs.'
    ],
    commandTitle: 'Audit B2B Guest Invitations via Graph & KQL',
    commandSample: 'AuditLogs\n| where OperationName == "Invite external user"\n| project TimeGenerated, InitiatedBy, InvitedGuest=TargetResources[0].userPrincipalName, Result\n\nGet-MgUser -Filter "userType eq \'Guest\'" -Top 25 | Select-Object DisplayName, Mail, CreatedDateTime',
    commandOutputTitle: 'Sample Guest Inventory Output',
    commandOutputSample: 'DisplayName          Mail                             CreatedDateTime\n-----------          ----                             ---------------\ncontractor.personal  contractor.personal@example.org  2026-12-08T14:22:18Z',
    triageSteps: [
      'Check the invited email domain against corporate vendor allowlists.',
      'Confirm whether the guest was granted SharePoint, Teams, or Entra role permissions.',
      'Review inviting account activity for high-volume invite anomalies.',
      'Remove unapproved guest accounts and tighten external collaboration allowlists.'
    ],
    verificationChecklist: [
      'Unapproved guest identities removed from Entra ID and Teams.',
      'Guest access reviews enabled for active external partners.',
      'Directory role assignment restrictions confirmed for B2B guests.'
    ],
    pitfalls: [
      'Default Entra settings permit standard employees and even existing guests to invite more guests; enforce the Guest Inviter role explicitly.'
    ],
    faqs: [
      { q: 'Can guest users receive Entra admin roles if misconfigured?', a: 'Yes, if explicitly assigned; restrict directory roles to corporate Member accounts.' },
      { q: 'Do SharePoint external shares create guest accounts?', a: 'Yes, Entra B2B integration with SharePoint/OneDrive emits Invite external user records.' },
      { q: 'How do I distinguish guest UPNs quickly?', a: 'Entra appends `#EXT#` followed by the host tenant domain.' }
    ]
  },
  {
    slug: 'redeem-external-user-invite-audit-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Redeem External User Invite Audit Forensics',
    title: 'Investigating Redeem External User Invite Events in Entra Logs',
    description: 'Track Redeem external user invite audit records to verify when B2B guests activate accounts and validate originating tenant trust.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Redeem external user invite Entra',
    mitreId: 'TA0003 / T1078',
    relatedRules: ['AV-006', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-11',
    directAnswer: 'The "Redeem external user invite" event confirms an invited B2B guest accepted their invitation and activated access inside Entra ID. Correlating redemption timestamps with the originating invitation, client IP, and external authentication method verifies whether the intended partner redeemed the invite or an unauthorized mailbox intercepted it.',
    intro: [
      'Sending an invite creates a pending guest object, while `Redeem external user invite` proves activation actually occurred. Separating invite from redemption narrows exposure timelines during incident investigations.',
      'An unexpectedly fast or geographically mismatched redemption deserves prompt verification with the sponsoring employee.'
    ],
    deepDive: [
      'Compare the IP address, external tenant ID, and identity provider (`Mail` OTP vs. federated Entra/Google) logged during redemption against the expected partner organization.'
    ],
    scenario: [
      'A partner invite intended for a UK supplier was redeemed from `203.0.113.188` outside expected hours via `partner.user@supplier.example`. Checking `Redeem external user invite` paired with `SigninLogs` flagged the mismatch before sensitive files were shared.'
    ],
    fieldTable: [
      ['activityDisplayName', 'B2B invite activation event', 'Redeem external user invite'],
      ['externalUserState', 'Changes Pending -> Accepted', 'Unexpected redemption of stale invite'],
      ['Source IP / Geo', 'Network redeeming invite', 'Mismatch with partner office region'],
      ['Authentication issuer', 'OTP vs. external Entra tenant', 'Unexpected identity provider fallback'],
      ['Sponsor correlation', 'Matches Invite external user', 'Long gap or reassigned email address']
    ],
    comparisonTitle: 'Pending Invite vs. Redeemed Active Guest',
    comparisonHeaders: ['State', 'PendingAcceptance', 'Accepted (Redeemed)'],
    comparisonRows: [
      ['Sign-In Capability', 'Cannot access resources yet', 'Active external identity subject to CA'],
      ['Audit Trigger', 'Invite external user', 'Redeem external user invite'],
      ['Cleanup Priority', 'Expire stale unredeemed invites', 'Review sign-ins and accessed files']
    ],
    jsonTitle: 'Sample Redeem External User Invite Record',
    jsonSample: '{\n  "id": "dir-audit-2031",\n  "activityDateTime": "2026-12-08T23:55:19Z",\n  "activityDisplayName": "Redeem external user invite",\n  "category": "UserManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "partner.user_supplier.example#EXT#@contoso-demo.invalid", "ipAddress": "203.0.113.188" } },\n  "targetResources": [{ "type": "User", "userPrincipalName": "partner.user_supplier.example#EXT#@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Correlate `ipAddress` (`203.0.113.188`) and redemption timestamp with subsequent SharePoint `FileAccessed` events.'
    ],
    commandTitle: 'Correlate Guest Invites and Redemptions in KQL',
    commandSample: 'AuditLogs\n| where OperationName in ("Invite external user", "Redeem external user invite")\n| project TimeGenerated, OperationName, TargetUser=TargetResources[0].userPrincipalName, InitiatedBy',
    commandOutputTitle: 'Sample Redemption Correlation Output',
    commandOutputSample: 'TimeGenerated        OperationName               TargetUser\n-------------        -------------               ----------\n2026-12-08T23:55:19Z Redeem external user invite partner.user_supplier.example#EXT#@contoso-demo.invalid',
    triageSteps: [
      'Link `Redeem external user invite` back to its originating `Invite external user` record.',
      'Validate the redeeming IP and country with the inviting employee.',
      'Check whether Conditional Access enforced MFA on the redeemed guest session.',
      'Revoke sessions or delete the guest account if redemption looks unexpected.'
    ],
    verificationChecklist: [
      'Partner identity confirmed by business sponsor.',
      'Guest MFA and Conditional Access enforcement verified.',
      'Stale unredeemed invitations pruned periodically.'
    ],
    pitfalls: [
      'Email OTP fallback allows access even without an Entra home tenant; review cross-tenant policies and require MFA for guests.'
    ],
    faqs: [
      { q: 'Can an unredeemed guest invite be resent or intercepted?', a: 'Invite links forwarded over email can be redeemed unless restricted by policy and verified controls.' },
      { q: 'Does guest MFA run in our tenant?', a: 'Yes, unless inbound cross-tenant MFA trust explicitly accepts the partner tenant claim.' },
      { q: 'Where do guest sign-ins appear afterward?', a: 'Inside Entra SigninLogs with `userType == "Guest"`.' }
    ]
  },
  {
    slug: 'add-device-entra-join-persistence-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'Add Device Entra Join Persistence Forensics',
    title: 'Hunting Add Device and Entra Join Persistence in Directory Logs',
    description: 'Audit Entra ID Add device and Register device events to spot unauthorized endpoints, enrollment spikes, or rogue join activity.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Add device Entra audit log',
    mitreId: 'TA0003 / T1098',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'Joining or registering an endpoint in Microsoft Entra ID writes "Add device" or "Add registered owner to device" audit logs. Monitoring unexpected OS types, foreign enrollment IPs, or sudden per-user device spikes helps defenders detect unauthorized device registrations attempting to gain persistent Primary Refresh Tokens or satisfy device-based Conditional Access rules.',
    intro: [
      'Device identity underpins Zero Trust access, Intune compliance, and Primary Refresh Token (PRT) issuance. Every unauthorized joined device expands the endpoint footprint trusted by tenant policies.',
      'Auditing `Add device` catches rogue endpoints early—especially when device join quotas are too permissive.'
    ],
    deepDive: [
      'Examine `DeviceOSType`, `DeviceTrustType` (`AzureAd` joined vs. `Workplace` registered), and `initiatedBy` IP. Compare enrollment volume against corporate hardware procurement and MDM Autopilot records.'
    ],
    scenario: [
      'An alert caught three `Add device` records in 20 minutes under `ops.user@contoso-demo.invalid` from `192.0.2.177` registering unapproved Linux and Windows hostnames absent from Intune Autopilot. IT removed the entries and capped per-user join limits.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Device object creation', 'Add device from unrecognized IP'],
      ['DeviceTrustType', 'Joined vs. Registered mode', 'Unexpected AzureAd join outside Autopilot'],
      ['DeviceOSType', 'Endpoint operating system', 'Unsupported or unexpected OS platform'],
      ['DisplayName', 'Registered hostname', 'Non-standard naming outside IT schema'],
      ['AccountEnabled', 'Device object status', 'Enabled unmanaged endpoint']
    ],
    comparisonTitle: 'Corporate Managed Join vs. Unapproved Registration',
    comparisonHeaders: ['Attribute', 'MDM / Autopilot Device', 'Unexpected Device Object'],
    comparisonRows: [
      ['Naming Schema', 'Matches corporate asset tag', 'Random or generic workstation name'],
      ['MDM Enrollment', 'Intune enrolled & compliant', 'Absent from MDM inventory'],
      ['Join Source', 'Corporate network / Autopilot profile', 'Unknown external residential/VPS IP']
    ],
    jsonTitle: 'Sample Add Device Directory Audit JSON',
    jsonSample: '{\n  "id": "dir-audit-2032",\n  "activityDateTime": "2026-12-09T09:30:11Z",\n  "activityDisplayName": "Add device",\n  "category": "Device",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "ops.user@contoso-demo.invalid", "ipAddress": "192.0.2.177" } },\n  "targetResources": [{ "type": "Device", "displayName": "WS-TEMP-991", "modifiedProperties": [{ "displayName": "DeviceTrustType", "newValue": "AzureAd" }, { "displayName": "DeviceOSType", "newValue": "Windows" }] }]\n}',
    jsonWalkthrough: [
      'Verify `DeviceTrustType` (`AzureAd`) against Intune Autopilot records to distinguish managed joins from personal or unauthorized additions.'
    ],
    commandTitle: 'Hunt New Device Registrations via KQL',
    commandSample: 'AuditLogs\n| where OperationName in ("Add device", "Add registered owner to device")\n| project TimeGenerated, OperationName, InitiatedBy, Device=TargetResources[0].displayName, Result',
    commandOutputTitle: 'Sample New Device Output',
    commandOutputSample: 'TimeGenerated        OperationName Device      Result\n-------------        ------------- ------      ------\n2026-12-09T09:30:11Z Add device    WS-TEMP-991 success',
    triageSteps: [
      'Cross-check newly added device IDs against Intune and asset-management inventories.',
      'Validate the registering user’s sign-in risk and source IP location.',
      'Disable or delete unapproved device objects in Entra ID.',
      'Restrict Entra Device Settings to require MFA and lower per-user join quotas.'
    ],
    verificationChecklist: [
      'Unauthorized device objects disabled or deleted from Entra ID.',
      'Affected user sessions revoked and MFA enrollment reviewed.',
      'Conditional Access requires compliant or hybrid-joined corporate devices.'
    ],
    pitfalls: [
      'Entra-registered BYOD devices are common when personal phones enroll; focus high-severity hunts on unexpected Entra-joined devices.'
    ],
    faqs: [
      { q: 'Does Entra allow standard users to join devices by default?', a: 'Yes, unless restricted inside Entra Device settings under "Users may join devices to Microsoft Entra".' },
      { q: 'Why require MFA on device registration?', a: 'It prevents compromised password-only sessions from silently enrolling new devices.' },
      { q: 'Does disabling a device revoke its PRT?', a: 'Disabling or deleting the Entra device invalidates future PRT refreshes.' }
    ]
  },
  {
    slug: 'update-device-ownership-compliance-spoof',
    layoutVariant: 'reference',
    seoTitle: 'Update Device Ownership Compliance Spoof',
    title: 'Auditing Update Device Ownership and Compliance Changes in Entra',
    description: 'Monitor Entra ID Update device audit logs for isCompliant toggles, device ownership edits, and unexpected trust attribute changes.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Update device isCompliant Entra audit',
    mitreId: 'TA0005 / T1562',
    relatedRules: ['AV-006'],
    readTime: '6 min read',
    published: '2026-12-09',
    updated: '2026-12-12',
    directAnswer: 'The "Update device" audit event records changes to device compliance, management flags, extension attributes, and ownership inside Microsoft Entra ID. Reviewing unexpected flips in isCompliant, isManaged, or accountEnabled helps SOC teams catch stale-endpoint reactivation or unauthorized attribute edits that bypass device-based Conditional Access policies.',
    intro: [
      'Conditional Access policies frequently grant smooth SSO access only when `isCompliant = true` or `isManaged = true`. Consequently, integrity of device attributes is critical to Zero Trust enforcement.',
      'Monitoring `Update device` ensures only authorized MDM connectors modify compliance states.'
    ],
    deepDive: [
      'Inspect `initiatedBy.app` to verify compliance flips originate from Microsoft Intune or approved partner MDM services—never unexpected user principals or custom scripts.'
    ],
    scenario: [
      'Audit review spotted `Update device` setting `IsCompliant` to `true` on `LAPTOP-OLD-22` from an unexpected custom automation app rather than Intune. Responders disabled the device object and audited the automation principal’s directory permissions.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Device attribute mutation', 'Update device altering compliance flags'],
      ['IsCompliant', 'MDM compliance status', 'Flipped true by non-MDM principal'],
      ['IsManaged', 'Management assertion flag', 'Modified outside Intune connector'],
      ['AccountEnabled', 'Device sign-in state', 'Disabled device silently re-enabled'],
      ['initiatedBy.app', 'Service modifying attribute', 'Not matching approved MDM AppId']
    ],
    comparisonTitle: 'Authorized MDM Compliance Update vs. Anomalous Edit',
    comparisonHeaders: ['Factor', 'Intune / Approved MDM', 'Unexpected Device Edit'],
    comparisonRows: [
      ['Actor Identity', 'Official Intune / MDM connector', 'Custom app or manual admin script'],
      ['Target Device', 'Active enrolled workstation', 'Stale or retired asset'],
      ['Conditional Access', 'Expected compliance refresh', 'Potential policy bypass risk']
    ],
    jsonTitle: 'Sample Update Device Compliance Record',
    jsonSample: '{\n  "id": "dir-audit-2033",\n  "activityDateTime": "2026-12-09T18:05:41Z",\n  "activityDisplayName": "Update device",\n  "category": "Device",\n  "result": "success",\n  "initiatedBy": { "app": { "displayName": "Custom-Asset-Script", "servicePrincipalId": "sp-custom-2033" } },\n  "targetResources": [{ "type": "Device", "displayName": "LAPTOP-OLD-22", "modifiedProperties": [{ "displayName": "IsCompliant", "oldValue": "[false]", "newValue": "[true]" }] }]\n}',
    jsonWalkthrough: [
      'Confirm `initiatedBy.app.displayName` matches Microsoft Intune or your approved partner MDM service.'
    ],
    commandTitle: 'Audit Device Compliance Attribute Updates',
    commandSample: 'AuditLogs\n| where OperationName == "Update device"\n| mv-expand tr = TargetResources\n| mv-expand mp = tr.modifiedProperties\n| where mp.displayName in ("IsCompliant", "IsManaged", "AccountEnabled")\n| project TimeGenerated, Device=tr.displayName, Prop=mp.displayName, Old=mp.oldValue, New=mp.newValue, InitiatedBy',
    commandOutputTitle: 'Sample Compliance Update Alert',
    commandOutputSample: 'TimeGenerated        Device        Prop        Old     New\n-------------        ------        ----        ---     ---\n2026-12-09T18:05:41Z LAPTOP-OLD-22 IsCompliant [false] [true]',
    triageSteps: [
      'Verify whether `initiatedBy` corresponds to Intune or an approved MDM integration.',
      'Check the target device’s last check-in timestamp inside Intune.',
      'Review Conditional Access sign-ins using the device shortly after the update.',
      'Remove excessive device-write permissions from non-MDM service principals.'
    ],
    verificationChecklist: [
      'Device compliance status reconciled with live MDM console.',
      'Custom apps restricted from updating device compliance properties.',
      'Stale or disabled devices excluded from policy bypass paths.'
    ],
    pitfalls: [
      'Routine Intune sync refreshes generate high volume; filter alerts specifically to non-Intune actors or disabled-to-enabled flips.'
    ],
    faqs: [
      { q: 'Can standard users mark their own device compliant?', a: 'No; elevated directory or MDM connector rights are required.' },
      { q: 'What about device extensionAttribute edits?', a: 'Monitor those too if dynamic groups or CA filters reference extension attributes.' },
      { q: 'Should non-compliant devices be purged regularly?', a: 'Yes, automated stale-device cleanup reduces residual attack surface.' }
    ]
  },
  {
    slug: 'workload-identity-federation-backdoor-entra',
    layoutVariant: 'playbook',
    seoTitle: 'Workload Identity Federation Backdoor Entra',
    title: 'Detecting Workload Identity Federation Changes in Entra Audit Logs',
    description: 'Audit Entra ID federatedIdentityCredentials additions to prevent unauthorized external OIDC issuers from obtaining cloud tokens.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Workload identity federation Entra audit',
    mitreId: 'TA0003 / T1098',
    relatedRules: ['AV-005'],
    readTime: '7 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'Workload Identity Federation lets external OIDC providers like GitHub Actions or cloud pipelines exchange signed tokens for Entra access without static client secrets. Auditing federatedIdentityCredentials additions ensures only approved repository subjects, trusted issuers, and exact token audiences can authenticate to privileged Microsoft Entra applications during CI/CD.',
    intro: [
      'Migrating from static client secrets to Workload Identity Federation eliminates long-lived password storage. However, an overly broad `subject` or unverified `issuer` claim grants external pipelines silent token access.',
      'Because federated credentials do not show up in PasswordCredentials sweeps, monitoring them explicitly closes a major blind spot.'
    ],
    deepDive: [
      'Inspect `issuer`, `subject`, and `audiences` inside `federatedIdentityCredentials` updates. Ensure subjects pin strictly to exact repositories, branches, or environments rather than broad wildcard or organization-wide claims.'
    ],
    scenario: [
      'During app governance review, an analyst spotted a new federated credential on `Deploy-Prod-App` trusting an unapproved external OIDC issuer, added by `ci.owner@contoso-demo.invalid` from `198.51.100.219`. Removing the unverified trust closed the secretless access path.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Federated credential mutation', 'Add federated identity credential'],
      ['issuer', 'Trusted external OIDC issuer URL', 'Unapproved external platform URL'],
      ['subject', 'Allowed external principal claim', 'Unscoped repo, fork, or branch value'],
      ['audiences', 'Expected token audience value', 'Mismatch with api://AzureADTokenExchange'],
      ['targetResources.displayName', 'Target App Registration', 'Production deployment or admin app']
    ],
    comparisonTitle: 'Scoped Federated Credential vs. Overly Broad Trust',
    comparisonHeaders: ['Attribute', 'Hardened OIDC Binding', 'Risky Trust Configuration'],
    comparisonRows: [
      ['Issuer', 'Approved corporate CI/CD OIDC URL', 'Unverified or personal account issuer'],
      ['Subject', 'Pinned to exact repo + prod env', 'Broad org, branch, or non-prod scope'],
      ['Audit Visibility', 'Tracked in app governance pipeline', 'Missed by secret-only scanners']
    ],
    jsonTitle: 'Sample Federated Identity Credential Addition JSON',
    jsonSample: '{\n  "id": "dir-audit-2034",\n  "activityDateTime": "2026-12-10T11:45:00Z",\n  "activityDisplayName": "Update application",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "ci.owner@contoso-demo.invalid", "ipAddress": "198.51.100.219" } },\n  "targetResources": [{ "type": "Application", "displayName": "Deploy-Prod-App", "modifiedProperties": [{ "displayName": "FederatedIdentityCredentials", "newValue": "{\\"issuer\\":\\"https://oidc.example-ci.invalid\\",\\"subject\\":\\"repo:org/app:ref:refs/heads/main\\"}" }] }]\n}',
    jsonWalkthrough: [
      'Always validate both the `issuer` URL and the exact `subject` scoping string against approved CI/CD ownership.'
    ],
    commandTitle: 'Enumerate Federated Credentials Across Apps',
    commandSample: 'Get-MgApplication -All | ForEach-Object {\n  $app = $_\n  Get-MgApplicationFederatedIdentityCredential -ApplicationId $app.Id |\n    Select-Object @{N="App";E={$app.DisplayName}}, Name, Issuer, Subject\n}',
    commandOutputTitle: 'Sample Federated Credential Inventory',
    commandOutputSample: 'App             Name         Issuer                          Subject\n---             ----         ------                          -------\nDeploy-Prod-App ext-ci-trust https://oidc.example-ci.invalid repo:org/app:ref:refs/heads/main',
    triageSteps: [
      'Audit all `federatedIdentityCredentials` additions across Entra directory logs.',
      'Confirm every `issuer` and `subject` matches an approved repository or workload.',
      'Review `AADServicePrincipalSignInLogs` for tokens issued via the federated credential.',
      'Remove unapproved federated trusts and tighten app ownership.'
    ],
    verificationChecklist: [
      'All federated credentials map to verified CI/CD repositories and environments.',
      'No unapproved external issuers remain trusted.',
      'Periodic scans inspect secrets, certs, and federated credentials together.'
    ],
    pitfalls: [
      'Inventory scripts that only check `PasswordCredentials` and `KeyCredentials` completely miss secretless federated identity trusts.'
    ],
    faqs: [
      { q: 'Does Workload Identity Federation replace client secrets securely?', a: 'Yes, when issuer and subject claims are tightly scoped to trusted workloads.' },
      { q: 'Can App Registration owners add federated credentials?', a: 'Yes; owners can manage federated credentials on their applications.' },
      { q: 'Where do federated token usages appear?', a: 'Inside `AADServicePrincipalSignInLogs` alongside workload IP telemetry.' }
    ]
  },
  {
    slug: 'managed-identity-token-abuse-entra-logs',
    layoutVariant: 'hunting',
    seoTitle: 'Managed Identity Credential Abuse Hunting',
    title: 'Hunting Managed Identity Anomalies in Entra Service Principal Logs',
    description: 'Monitor Azure Managed Identity sign-in logs and role grants in Entra ID to detect unexpected API calls or over-privileged assignments.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Managed Identity Entra audit logs',
    mitreId: 'TA0004 / T1550',
    relatedRules: ['AV-005', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-10',
    updated: '2026-12-13',
    directAnswer: 'Managed Identities eliminate stored credentials for Azure workloads, yet they remain high-value non-human identities carrying Entra or Graph role assignments. Auditing AADManagedIdentitySignInLogs and permission grants catches unexpected target resources, sudden API scope additions, or abnormal source IPs outside normal cloud workload regions.',
    intro: [
      'Security teams often treat Managed Identities as low risk because they lack static passwords. In practice, an over-privileged Managed Identity holding `RoleManagement.ReadWrite.Directory` or `Mail.Read` still carries significant blast radius.',
      'Combining role-grant monitoring with dedicated Managed Identity sign-in telemetry keeps cloud automation visible.'
    ],
    deepDive: [
      'Separate `AADManagedIdentitySignInLogs` from standard interactive logs. Baseline expected `ResourceDisplayName` endpoints and Azure IP regions, then alert on new Microsoft Graph scopes or unfamiliar callers.'
    ],
    scenario: [
      'An alert in `AADManagedIdentitySignInLogs` flagged a VM Managed Identity contacting Microsoft Graph unexpectedly from a region outside production hosting. Reviewing correlated `AuditLogs` discovered an over-scoped test permission assigned earlier, which responders promptly removed.'
    ],
    fieldTable: [
      ['ServicePrincipalType', 'ManagedIdentity vs. Application', 'Confirms workload identity object'],
      ['ResourceDisplayName', 'API requested by workload', 'Unexpected jump to Microsoft Graph'],
      ['AppRole.Value', 'Granted permission scope', 'Excessive directory or mail roles'],
      ['IPAddress / Region', 'Cloud egress location', 'Outside approved Azure workload region'],
      ['ResultType', 'Token acquisition outcome', 'Repeated denials or sudden successes']
    ],
    comparisonTitle: 'Scoped Managed Identity vs. Over-Privileged Identity',
    comparisonHeaders: ['Control', 'Least-Privilege Workload', 'High-Risk Configuration'],
    comparisonRows: [
      ['Permissions', 'Specific Key Vault / Storage role', 'Tenant-wide Graph write permissions'],
      ['Telemetry', 'Predictable Azure region & target API', 'New APIs or unexpected egress'],
      ['Governance', 'Linked to owner resource group', 'Orphaned role grants after migration']
    ],
    jsonTitle: 'Sample Managed Identity Sign-In Telemetry',
    jsonSample: '{\n  "id": "mi-signin-2035",\n  "createdDateTime": "2026-12-10T15:19:44Z",\n  "servicePrincipalName": "vm-automation-mi",\n  "servicePrincipalId": "sp-mi-2035",\n  "resourceDisplayName": "Microsoft Graph",\n  "ipAddress": "192.0.2.205",\n  "resultType": "0"\n}',
    jsonWalkthrough: [
      'Unexpected shifts in `resourceDisplayName`—for example, a storage worker calling Microsoft Graph—provide crisp anomaly detection.'
    ],
    commandTitle: 'Hunt Unusual Managed Identity API Access in KQL',
    commandSample: 'AADManagedIdentitySignInLogs\n| summarize TargetAPIs=make_set(ResourceDisplayName), IPs=make_set(IPAddress), Count=count() by ServicePrincipalName\n| where TargetAPIs has "Microsoft Graph"',
    commandOutputTitle: 'Sample Managed Identity Summary',
    commandOutputSample: 'ServicePrincipalName  TargetAPIs          Count\n--------------------  ----------          -----\nvm-automation-mi      ["Microsoft Graph"] 14',
    triageSteps: [
      'Review which Azure resource owns the Managed Identity and confirm business purpose.',
      'Enumerate Entra app roles and Azure RBAC assignments linked to its Service Principal.',
      'Compare requested APIs and egress IPs against the workload’s baseline.',
      'Remove excess permissions and enforce Conditional Access for workload identities where licensed.'
    ],
    verificationChecklist: [
      'Excess Graph or directory roles revoked from the Managed Identity.',
      'Workload egress and API usage aligned with architectural baseline.',
      'Dedicated alerts active on `AADManagedIdentitySignInLogs` anomalies.'
    ],
    pitfalls: [
      'Interactive `SigninLogs` exclude Managed Identities completely—always ingest and query `AADManagedIdentitySignInLogs` separately.'
    ],
    faqs: [
      { q: 'Are Managed Identities safer than static client secrets?', a: 'Yes for credential rotation, though least-privilege permissions remain equally vital.' },
      { q: 'Can Conditional Access cover Managed Identities?', a: 'Conditional Access for workload identities covers single-tenant service principals, not all managed identity types.' },
      { q: 'Where are Managed Identity Graph grants logged?', a: 'Under `Add app role assignment to service principal` in Entra Audit Logs.' }
    ]
  },
  {
    slug: 'entra-connect-sync-msol-account-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'Entra Connect Sync MSOL Account Forensics',
    title: 'Auditing Entra Connect Sync and MSOL Account Activity in Logs',
    description: 'Monitor Entra Connect Sync directory service accounts and synchronization events to detect abnormal updates or credential changes.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Entra Connect Sync MSOL forensics',
    mitreId: 'TA0003 / T1098',
    relatedRules: ['AV-011', 'AV-006'],
    readTime: '8 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'Microsoft Entra Connect Sync uses a high-privilege directory synchronization account (often prefixed Sync_ or MSOL_) bridging on-premises Active Directory with cloud identities. Auditing its sign-in IPs, directory write scope, and password resets ensures unauthorized changes never alter cloud passwords, group memberships, or hybrid authentication trust.',
    intro: [
      'Hybrid identity environments grant Entra Connect Sync extraordinary authority over synchronized users and groups. Compromising or misconfiguring the sync pipeline bridges on-premises and cloud control planes.',
      'Baseline expectations are straightforward: sync traffic should originate solely from designated sync server egress IPs.'
    ],
    deepDive: [
      'Monitor `On-Premises Directory Synchronization Service Account` sign-ins in Entra alongside unexpected `Reset user password`, `Update user`, or sync configuration modifications initiated outside maintenance windows.'
    ],
    scenario: [
      'A SOC monitor flagged the `Sync_Host01` service account authenticating from `203.0.113.235`, outside the corporate data center static NAT pool. Immediate isolation of the sync host and review of recent `AuditLogs` prevented unapproved directory writes.'
    ],
    fieldTable: [
      ['initiatedBy.user', 'Sync_* or directory sync principal', 'Activity outside known sync server IP'],
      ['ipAddress', 'Originating sync egress address', 'Mismatch with approved datacenter NAT'],
      ['activityDisplayName', 'Directory updates pushed by sync', 'Unexpected bulk edits or admin changes'],
      ['Directory sync role', 'Synchronization Accounts role', 'Verify no extra accounts hold role'],
      ['Configuration changes', 'Staging/PHS/PTA settings edits', 'Unscheduled hybrid auth change']
    ],
    comparisonTitle: 'Healthy Hybrid Sync vs. Suspicious Sync Telemetry',
    comparisonHeaders: ['Signal', 'Expected Sync Baseline', 'Anomalous Indicator'],
    comparisonRows: [
      ['Source IP', 'Static corporate sync server NAT', 'External VPS or unknown network'],
      ['Change Scope', 'Routine attribute deltas', 'Unexpected bulk deletes or resets'],
      ['Role Holders', 'Single managed sync service principal', 'Extra unapproved accounts added']
    ],
    jsonTitle: 'Sample Sync Account Directory Audit Record',
    jsonSample: '{\n  "id": "dir-audit-2036",\n  "activityDateTime": "2026-12-11T03:12:40Z",\n  "activityDisplayName": "Update user",\n  "category": "UserManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "Sync_Host01@contoso-demo.invalid", "ipAddress": "203.0.113.235" } },\n  "targetResources": [{ "type": "User", "userPrincipalName": "exec.lead@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Any `Sync_` account traffic arriving from an IP outside corporate datacenter egress (`203.0.113.235`) demands urgent Tier-0 escalation.'
    ],
    commandTitle: 'Audit Directory Sync Account Activity in KQL',
    commandSample: 'AuditLogs\n| where InitiatedBy has "Sync_" or InitiatedBy has "On-Premises Directory Synchronization"\n| summarize Events=count() by OperationName, tostring(InitiatedBy.user.ipAddress)\n| order by Events desc',
    commandOutputTitle: 'Sample Sync Source IP Summary',
    commandOutputSample: 'OperationName  ipAddress        Events\n-------------  ---------        ------\nUpdate user    192.0.2.10       412\nUpdate user    203.0.113.235    1',
    triageSteps: [
      'Verify the sync account’s egress IP matches approved primary and staging sync servers.',
      'Confirm only intended accounts hold the Directory Synchronization Accounts role.',
      'Review recent sync-initiated mutations targeting privileged cloud accounts.',
      'Isolate suspicious sync hosts and rotate sync credentials per Microsoft recovery guidance.'
    ],
    verificationChecklist: [
      'Sync server hosts patched, isolated, and treated as Tier-0 assets.',
      'Cloud-only emergency and Global Admin accounts excluded from AD sync.',
      'Continuous alerts active for unexpected sync account egress IPs.'
    ],
    pitfalls: [
      'Avoid syncing privileged cloud-only Global Admin accounts from Active Directory; keep cloud administration strictly separated from on-premises Tier-0 risk.'
    ],
    faqs: [
      { q: 'Should Entra Connect servers be treated as Tier-0?', a: 'Yes, Microsoft classifies hybrid identity sync servers as Tier-0 infrastructure.' },
      { q: 'Why alert on unexpected staging-server sign-ins?', a: 'An unauthorized server attempting to sync creates immediate hybrid integrity risk.' },
      { q: 'Where are sync account sign-ins visible?', a: 'Inside Entra SigninLogs and AuditLogs filtered by the Sync_ identity.' }
    ]
  },
  {
    slug: 'pass-through-auth-pta-agent-tampering-logs',
    layoutVariant: 'reference',
    seoTitle: 'Pass-Through Auth PTA Agent Tampering Logs',
    title: 'Monitoring Pass-Through Authentication (PTA) Agent Events in Entra',
    description: 'Audit Entra ID Pass-Through Authentication agent registrations and health telemetry to detect unapproved hybrid authentication connectors.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Pass-Through Authentication agent logs',
    mitreId: 'TA0006 / T1556',
    relatedRules: ['AV-006', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-11',
    updated: '2026-12-14',
    directAnswer: 'Pass-Through Authentication (PTA) agents validate cloud user passwords directly against on-premises Active Directory. Auditing agent registration, machine names, egress IPs, and health changes inside Entra ID ensures only hardened Tier-0 servers participate in live authentication processing and helps spot unexpected agent additions or outages.',
    intro: [
      'Organizations using PTA rely on lightweight on-premises agents to validate Entra sign-ins directly against domain controllers. Every registered PTA agent forms part of the tenant’s core authentication path.',
      'Monitoring connector registration and operational health protects both sign-in integrity and tenant availability.'
    ],
    deepDive: [
      'Track hybrid authentication configuration changes alongside agent registration logs. Compare hostnames and egress IPs strictly against approved data center servers, and enforce host hardening equivalent to domain controllers.'
    ],
    scenario: [
      'A hybrid monitoring rule noticed a new PTA agent registering from `203.0.113.199` under an unfamiliar server name outside the approved Tier-0 OU. Infrastructure engineers blocked the registration and audited the authorizing Hybrid Identity Admin session.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Agent or hybrid auth config change', 'Unexpected PTA agent registration'],
      ['Agent hostname', 'Server running PTA connector', 'Not in approved Tier-0 server inventory'],
      ['External IP', 'Agent outbound Entra IP', 'Mismatch with corporate NAT pool'],
      ['Agent status', 'Active vs. Inactive health state', 'Unplanned drop impacting logins'],
      ['initiatedBy', 'Admin enrolling the agent', 'Off-hours Hybrid Identity Admin activity']
    ],
    comparisonTitle: 'Hardened PTA Agent vs. Unapproved Connector',
    comparisonHeaders: ['Factor', 'Approved Tier-0 Server', 'Risky PTA Agent'],
    comparisonRows: [
      ['Placement', 'Isolated Tier-0 server with MFA admin', 'Shared or workstation-grade host'],
      ['Inventory Status', 'Listed in Entra & CMDB baseline', 'Unfamiliar hostname or IP'],
      ['Monitoring', 'EDR + connector health alerts', 'Unmonitored outbound connector']
    ],
    jsonTitle: 'Sample PTA Configuration Audit Record',
    jsonSample: '{\n  "id": "dir-audit-2037",\n  "activityDateTime": "2026-12-11T16:40:12Z",\n  "activityDisplayName": "Register connector",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "hybrid.admin@contoso-demo.invalid", "ipAddress": "203.0.113.199" } },\n  "targetResources": [{ "type": "Other", "displayName": "PTA-Agent-Unknown02" }]\n}',
    jsonWalkthrough: [
      'Match every newly registered connector name and IP against your documented hybrid authentication server inventory.'
    ],
    commandTitle: 'Check Connector Registration Events in KQL',
    commandSample: 'AuditLogs\n| where OperationName has_any ("connector", "pass-through", "agent")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result',
    commandOutputTitle: 'Sample Connector Registration Output',
    commandOutputSample: 'TimeGenerated        OperationName      TargetName\n-------------        -------------      ----------\n2026-12-11T16:40:12Z Register connector PTA-Agent-Unknown02',
    triageSteps: [
      'Validate any newly registered PTA agent hostname and egress IP against change records.',
      'Confirm the server resides in an isolated Tier-0 OU with full EDR telemetry.',
      'Decommission unapproved agents immediately from the Entra Connect blade.',
      'Review hybrid admin sign-ins for unauthorized enrollment attempts.'
    ],
    verificationChecklist: [
      'Only authorized Tier-0 servers appear under active PTA agents.',
      'All PTA hosts maintain current security patches and EDR coverage.',
      'Consider evaluating PHS migration to reduce on-premises auth dependency.'
    ],
    pitfalls: [
      'Removing the last healthy PTA agent causes immediate cloud sign-in outages; verify redundancy before deregistering questionable nodes.'
    ],
    faqs: [
      { q: 'Does PTA require inbound firewall ports open?', a: 'No; PTA agents connect outbound over HTTPS to Entra service buses.' },
      { q: 'Should cloud-only accounts rely on PTA?', a: 'No; break-glass cloud-only accounts stay independent of on-premises auth agents.' },
      { q: 'How does PHS compare operationally to PTA?', a: 'PHS provides cloud resilience during on-premises outages and eliminates live agent dependency.' }
    ]
  },
  {
    slug: 'password-hash-sync-phs-security-auditing',
    layoutVariant: 'playbook',
    seoTitle: 'Password Hash Sync PHS Security Auditing',
    title: 'Auditing Password Hash Sync (PHS) Health and Security in Entra ID',
    description: 'Monitor Entra ID Password Hash Sync status, hybrid sync configuration changes, and leaked-credential protection readiness across tenants.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Password Hash Sync PHS auditing Entra',
    mitreId: 'TA0006 / T1556',
    relatedRules: ['AV-006', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'Password Hash Sync (PHS) synchronizes doubly hashed AD credentials to Entra ID, powering cloud authentication resilience and leaked-credential detections in Identity Protection. Auditing PHS toggle events, sync freshness, and Directory Sync service account rights ensures synchronization remains healthy and free from unapproved feature disablement.',
    intro: [
      'Enabling PHS strengthens hybrid resilience by keeping sign-ins running during on-premises outages and feeding Entra ID Protection leaked-credential intelligence.',
      'Auditing PHS ensures nobody silently disables sync or alters synchronization permissions without approval.'
    ],
    deepDive: [
      'Watch both Entra Connect Health sync alerts and Entra directory audit events reflecting feature configuration changes or stalled hash uploads exceeding expected intervals.'
    ],
    scenario: [
      'A monitoring check alerted that Password Hash Sync had not completed for 4 hours following an unapproved change by `hybrid.ops@contoso-demo.invalid` from `192.0.2.150`. Restoring PHS preserved sign-in resilience and leaked-password risk reporting.'
    ],
    fieldTable: [
      ['onPremisesSyncEnabled', 'Directory sync toggle state', 'Unexpected disablement on tenant'],
      ['LastPasswordSyncTime', 'Freshness of PHS heartbeat', 'Stale gap indicating stopped sync'],
      ['Sync service principal', 'Identity performing sync', 'Anomalous external egress IP'],
      ['Identity Protection feed', 'Leaked-credential detection', 'Depends on active PHS telemetry'],
      ['initiatedBy', 'Admin modifying sync config', 'Missing maintenance change ticket']
    ],
    comparisonTitle: 'Healthy PHS Baseline vs. Misconfigured Sync State',
    comparisonHeaders: ['Metric', 'Healthy PHS Operation', 'Drift / Incident Signal'],
    comparisonRows: [
      ['Sync Interval', 'Fresh heartbeats within minutes', 'Hours elapsed without update'],
      ['Feature State', 'Enabled per hybrid architecture', 'Silently toggled off'],
      ['Admin Access', 'Protected Tier-0 sync servers', 'Broad access to sync host']
    ],
    jsonTitle: 'Sample Sync Configuration Audit Event',
    jsonSample: '{\n  "id": "dir-audit-2038",\n  "activityDateTime": "2026-12-12T08:12:09Z",\n  "activityDisplayName": "Update directory feature",\n  "category": "DirectoryManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "hybrid.ops@contoso-demo.invalid", "ipAddress": "192.0.2.150" } },\n  "targetResources": [{ "type": "Directory", "modifiedProperties": [{ "displayName": "PasswordHashSync", "oldValue": "[true]", "newValue": "[false]" }] }]\n}',
    jsonWalkthrough: [
      'Flag any feature change disabling `PasswordHashSync` so hybrid resilience and risk detections stay continuous.'
    ],
    commandTitle: 'Check Tenant Sync Status via Graph & KQL',
    commandSample: 'AuditLogs\n| where OperationName has_any ("directory feature", "synchronization", "sync")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources\n\nGet-MgOrganization | Select-Object DisplayName, OnPremisesSyncEnabled, OnPremisesLastPasswordSyncDateTime',
    commandOutputTitle: 'Sample PHS Health Output',
    commandOutputSample: 'DisplayName   OnPremisesSyncEnabled OnPremisesLastPasswordSyncDateTime\n-----------   --------------------- ----------------------------------\nContoso Demo  True                  2026-12-12T08:05:00Z',
    triageSteps: [
      'Confirm `OnPremisesLastPasswordSyncDateTime` updates regularly.',
      'Investigate any `Update directory feature` disabling PHS unexpectedly.',
      'Verify Entra Connect server integrity and authorized sync accounts.',
      'Re-enable PHS once root cause is cleared and verify leaked-credential signals.'
    ],
    verificationChecklist: [
      'PHS enabled and heartbeats arriving within expected cadence.',
      'Sync host restricted to Tier-0 administrators.',
      'Alerts active for stalled sync exceeding SLA threshold.'
    ],
    pitfalls: [
      'PHS does not store cleartext or reversible AD passwords in Entra ID; verify compliance documentation reflects Microsoft’s per-user salted hash architecture.'
    ],
    faqs: [
      { q: 'Does PHS benefit organizations using Federation or PTA?', a: 'Yes, PHS can run alongside Federation/PTA for backup authentication and leaked-credential detection.' },
      { q: 'Who can alter hybrid sync features?', a: 'Global Administrators and Hybrid Identity Administrators.' },
      { q: 'Why alert on stale PHS timestamps?', a: 'A silent sync failure degrades both outage fallback and Entra risk detections.' }
    ]
  },
  {
    slug: 'adfs-trust-modification-audit-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'AD FS Trust Modification Audit Forensics',
    title: 'Investigating AD FS Trust Modifications in Entra Audit Logs',
    description: 'Detect Entra ID federation trust updates, token-signing certificate changes, and issuer URL modifications impacting AD FS SSO.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'AD FS trust modification Entra logs',
    mitreId: 'TA0003 / T1484',
    relatedRules: ['AV-006', 'AV-011'],
    readTime: '8 min read',
    published: '2026-12-12',
    updated: '2026-12-15',
    directAnswer: 'In AD FS federated tenants, Entra ID logs updates to relying-party trust metadata—including token-signing certificates, issuer URIs, and passive endpoints—under "Set federation settings on domain". Monitoring these rare events immediately alerts defenders to unauthorized certificate swaps or issuer redirection that undermines cloud authentication assurance.',
    intro: [
      'Federated Microsoft 365 tenants trust cryptographic assertions signed by their on-premises AD FS farm. Any unapproved change to Entra’s stored signing certificate or issuer endpoint threatens tenant-wide authentication integrity.',
      'Because certificate rollovers follow predictable schedules, alerting on every trust modification produces near-zero noise.'
    ],
    deepDive: [
      'Compare `TokenSigningCertificate` thumbprints and `IssuerUri` deltas against scheduled PKI rollover documentation. Also correlate cloud `Set federation settings on domain` logs with on-premises AD FS farm health audits.'
    ],
    scenario: [
      'An alert surfaced `Set federation settings on domain` updating the signing certificate thumbprint on `contoso-demo.invalid` via `fed.ops@contoso-demo.invalid` from `198.51.100.233` outside the annual rollover calendar. Responders halted the edit and checked AD FS server logs.'
    ],
    fieldTable: [
      ['activityDisplayName', 'Federation trust metadata update', 'Set federation settings on domain'],
      ['TokenSigningCertificate', 'Public cert validating SAML tokens', 'Unexpected thumbprint swap'],
      ['NextSigningCertificate', 'Staged secondary rollover cert', 'Unknown backup certificate appended'],
      ['IssuerUri / LogOffUri', 'Federated IdP endpoint URIs', 'Redirect to non-corporate host'],
      ['initiatedBy', 'Admin modifying trust settings', 'Missing PKI rollover change ticket']
    ],
    comparisonTitle: 'Scheduled Certificate Rollover vs. Suspicious Trust Edit',
    comparisonHeaders: ['Signal', 'Planned PKI Rollover', 'Anomalous Trust Update'],
    comparisonRows: [
      ['Timing', 'Published annual rollover window', 'Unscheduled off-hours edit'],
      ['Cert Thumbprint', 'Matches corporate AD FS farm', 'Unknown external certificate'],
      ['Approval', 'IAM + PKI ticket sign-off', 'No matching change record']
    ],
    jsonTitle: 'Sample AD FS Federation Settings Update JSON',
    jsonSample: '{\n  "id": "dir-audit-2039",\n  "activityDateTime": "2026-12-12T22:45:10Z",\n  "activityDisplayName": "Set federation settings on domain",\n  "category": "DirectoryManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "fed.ops@contoso-demo.invalid", "ipAddress": "198.51.100.233" } },\n  "targetResources": [{ "type": "Domain", "displayName": "contoso-demo.invalid", "modifiedProperties": [{ "displayName": "SigningCertificate", "oldValue": "THUMBPRINT-OLD-01", "newValue": "THUMBPRINT-NEW-99" }] }]\n}',
    jsonWalkthrough: [
      'Confirm `THUMBPRINT-NEW-99` matches the active AD FS server certificate before allowing federated sign-ins to proceed.'
    ],
    commandTitle: 'Alert on Federation Trust Edits in KQL',
    commandSample: 'AuditLogs\n| where OperationName in ("Set federation settings on domain", "Update domain")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result',
    commandOutputTitle: 'Sample Federation Update Output',
    commandOutputSample: 'TimeGenerated        OperationName                     Domain\n-------------        -------------                     ------\n2026-12-12T22:45:10Z Set federation settings on domain contoso-demo.invalid',
    triageSteps: [
      'Verify the signing certificate thumbprint directly against healthy AD FS farm metadata.',
      'Check the initiating administrator’s session for anomalous sign-in indicators.',
      'Confirm break-glass `.onmicrosoft.com` cloud admin access remains operational.',
      'Revert unauthorized trust edits and consider auditing federated sign-in artifacts.'
    ],
    verificationChecklist: [
      'Trusted certificates match authorized AD FS farm thumbprints only.',
      'AD FS farm hosts validated clean and patched.',
      'Permanent SIEM alert enabled for every federation metadata update.'
    ],
    pitfalls: [
      'Automated AD FS certificate rollover updates Entra metadata normally; tag expected rollover windows and alert on unapproved thumbprints.'
    ],
    faqs: [
      { q: 'Why keep emergency accounts cloud-only in AD FS environments?', a: 'So responders stay logged in even during AD FS outages or trust compromises.' },
      { q: 'Should teams audit both current and next signing certs?', a: 'Yes, an unapproved staged secondary certificate weakens trust boundaries too.' },
      { q: 'Can federated sign-in anomalies appear in AuditVane?', a: 'Yes, cross-check AV-006 sign-in anomalies alongside federation directory logs.' }
    ]
  },
  {
    slug: 'mail-readwrite-oauth-scope-abuse-detection',
    layoutVariant: 'playbook',
    seoTitle: 'Mail.ReadWrite OAuth Scope Abuse Detection',
    title: 'Detecting Mail.ReadWrite OAuth Scope Grants and Abuse in M365 Logs',
    description: 'Hunt Mail.ReadWrite delegated and application grants in Entra ID and correlate mailbox access inside Purview MailItemsAccessed.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Mail.ReadWrite OAuth scope detection',
    mitreId: 'TA0009 / T1114',
    relatedRules: ['AV-005', 'AV-007'],
    readTime: '7 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'The Microsoft Graph Mail.ReadWrite permission lets an authorized application read, draft, modify, or move mailbox messages without interactive user logins. Defenders pair Entra consent and app-role logs with Purview MailItemsAccessed telemetry using ClientAppId to verify legitimate email integrations and quickly isolate unauthorized mailbox access.',
    intro: [
      '`Mail.ReadWrite` goes beyond reading email—it authorizes message edits, folder moves, and draft manipulation through Microsoft Graph. Whether granted via delegated consent or daemon app roles, it merits strict governance.',
      'Correlating grant records with actual mailbox telemetry distinguishes unused apps from active data access.'
    ],
    deepDive: [
      'Inspect `ConsentContext.Scope` and `AppRole.Value` for `Mail.ReadWrite`, then pivot on the application’s `ClientAppId` inside Purview `MailItemsAccessed` (`AppAccessContext.ClientAppId`) to scope impacted mailboxes.'
    ],
    scenario: [
      'An AV-005 alert flagged `Mail.ReadWrite` assigned to `DocSync-Helper` with `ConsentType = Principal` for `ap.manager@contoso-demo.invalid`. Pivoting on `ClientAppId` inside Purview `MailItemsAccessed` showed unexpected message reads, triggering immediate grant removal.'
    ],
    fieldTable: [
      ['ConsentContext.Scope', 'Delegated OAuth scopes granted', 'Contains Mail.ReadWrite + offline_access'],
      ['AppRole.Value', 'Application-only Graph role', 'Tenant-wide Mail.ReadWrite daemon access'],
      ['AppAccessContext.ClientAppId', 'App GUID in Purview logs', 'Proves exact mailboxes accessed'],
      ['MailAccessType', 'Bind vs. Sync telemetry', 'Sudden Sync spikes via external app'],
      ['Exchange RBAC scope', 'Scoped app mailbox restriction', 'Missing scope exposes all mailboxes']
    ],
    comparisonTitle: 'Delegated Mail.ReadWrite vs. Application Mail.ReadWrite',
    comparisonHeaders: ['Factor', 'Delegated Grant', 'Application Role'],
    comparisonRows: [
      ['Scope', 'Authorized user mailbox(es)', 'All mailboxes unless RBAC-scoped'],
      ['Login Required', 'User refresh token context', 'Autonomous daemon credentials'],
      ['Primary Log Pivot', 'OAuth2PermissionGrant + UAL', 'AppRoleAssignment + MailItemsAccessed']
    ],
    jsonTitle: 'Sample Purview MailItemsAccessed Tied to OAuth App',
    jsonSample: '{\n  "CreationTime": "2026-12-13T12:14:22Z",\n  "Operation": "MailItemsAccessed",\n  "UserId": "ap.manager@contoso-demo.invalid",\n  "ClientIPAddress": "192.0.2.214",\n  "AppAccessContext": { "ClientAppId": "6666eeee-0000-4000-8000-000000002040" },\n  "OperationProperties": [{ "Name": "MailAccessType", "Value": "Bind" }]\n}',
    jsonWalkthrough: [
      'Matching `AppAccessContext.ClientAppId` back to the Entra `OAuth2PermissionGrant` proves which exact application accessed the mailbox.'
    ],
    commandTitle: 'Audit Apps Holding Mail.ReadWrite via Graph',
    commandSample: 'Get-MgOauth2PermissionGrant -All | Where-Object { $_.Scope -match "Mail\\.ReadWrite" } | Select-Object ClientId, ConsentType, Scope\n\nOfficeActivity\n| where Operation == "MailItemsAccessed"\n| where tostring(AppAccessContext) has "6666eeee-0000-4000-8000-000000002040"',
    commandOutputTitle: 'Sample Mail.ReadWrite Grant Hit',
    commandOutputSample: 'ClientId         ConsentType Scope\n--------         ----------- -----\nsp-docsync-2040  Principal   Mail.ReadWrite offline_access',
    triageSteps: [
      'Identify all delegated grants and app roles containing `Mail.ReadWrite`.',
      'Verify business justification and approved Exchange RBAC mailbox scoping.',
      'Pivot on `ClientAppId` in Purview `MailItemsAccessed` to scope accessed mailboxes.',
      'Revoke unauthorized grants and disable the enterprise service principal.'
    ],
    verificationChecklist: [
      'Unapproved `Mail.ReadWrite` grants and app roles removed.',
      'Impacted mailboxes reviewed for message changes or deleted drafts.',
      'Exchange RBAC for Applications applied to approved mail apps.'
    ],
    pitfalls: [
      'Remember `Mail.ReadWrite` operates strictly via Graph/REST APIs without creating Exchange Inbox Rules, so check AV-005 and AV-007 together.'
    ],
    faqs: [
      { q: 'Does Exchange Application Access Policy work with Mail.ReadWrite?', a: 'Yes, though Microsoft recommends migrating to newer RBAC for Applications in Exchange Online.' },
      { q: 'Why pair Mail.ReadWrite checks with MailItemsAccessed?', a: 'Grant logs prove capability while MailItemsAccessed confirms actual mailbox reads.' },
      { q: 'Which AuditVane rules cover this path?', a: 'AV-005 detects grants and AV-007 surfaces mailbox access telemetry.' }
    ]
  },
  {
    slug: 'mail-send-oauth-scope-abuse-investigation',
    layoutVariant: 'walkthrough',
    seoTitle: 'Mail.Send OAuth Scope Relay Investigation',
    title: 'Investigating Mail.Send OAuth Scope Abuse in Microsoft 365 Logs',
    description: 'Audit Mail.Send OAuth permission grants in Entra ID and trace automated outbound message activity inside Exchange and Purview audit logs.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Mail.Send OAuth scope M365 logs',
    mitreId: 'TA0009 / T1114',
    relatedRules: ['AV-005', 'AV-008'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-16',
    directAnswer: 'The Microsoft Graph Mail.Send scope allows an application to dispatch emails directly as a user or any tenant mailbox without opening Outlook. Combining Entra grant audits with Purview Send telemetry and message trace logs helps defenders verify legitimate notification apps and quickly isolate unauthorized automated outbound mail.',
    intro: [
      'Apps holding `Mail.Send` bypass traditional SMTP authentication controls entirely, calling Microsoft Graph over HTTPS instead. Unapproved grants create a clean path for internal or external spoofing from real employee mailboxes.',
      'Auditing both grant creation and Graph-based `Send` events catches anomalies quickly.'
    ],
    deepDive: [
      'Prioritize external or newly added multi-tenant apps granted `Mail.Send`—especially application-only roles lacking Exchange RBAC restrictions. Cross-reference `AppAccessContext.ClientAppId` in Exchange `Send` events.'
    ],
    scenario: [
      'Helpdesk escalated unusual outbound invoice messages sent from `ar.team@contoso-demo.invalid` despite zero suspicious interactive OWA logins. AuditVane AV-005 traced the sends to an unapproved `Mail.Send` OAuth grant approved earlier that morning from `198.51.100.188`.'
    ],
    fieldTable: [
      ['Scope / AppRole.Value', 'Granted mail dispatch permission', 'Unexpected Mail.Send grant'],
      ['AppAccessContext.ClientAppId', 'App GUID sending mail', 'Unapproved app in Purview Send logs'],
      ['Operation = Send', 'Purview Exchange send record', 'Burst of messages outside user hours'],
      ['ConsentType', 'Single user vs. AllPrincipals', 'Tenant-wide send capability'],
      ['Exchange Message Trace', 'Recipient & subject metadata', 'Confirm full outbound scope']
    ],
    comparisonTitle: 'SMTP Relay vs. Graph Mail.Send App',
    comparisonHeaders: ['Characteristic', 'Authenticated SMTP', 'Graph Mail.Send OAuth'],
    comparisonRows: [
      ['Audit Signal', 'Legacy Auth sign-in (AV-002)', 'OAuth grant (AV-005) + Send telemetry'],
      ['Blocked by Legacy Auth Block?', 'Yes', 'No — uses modern HTTPS Graph'],
      ['Least-Privilege Fix', 'Disable SMTP per mailbox', 'Exchange RBAC for Applications']
    ],
    jsonTitle: 'Sample Mail.Send Delegated Grant Audit Record',
    jsonSample: '{\n  "id": "dir-audit-2041",\n  "activityDateTime": "2026-12-13T17:10:05Z",\n  "activityDisplayName": "Add OAuth2PermissionGrant",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "ar.team@contoso-demo.invalid", "ipAddress": "198.51.100.188" } },\n  "targetResources": [{ "type": "ServicePrincipal", "displayName": "Microsoft Graph", "modifiedProperties": [{ "displayName": "DelegatedPermissionGrant.Scope", "newValue": "Mail.Send offline_access" }] }]\n}',
    jsonWalkthrough: [
      'Notice `Mail.Send` paired with `offline_access` enables ongoing background sending without user interaction.'
    ],
    commandTitle: 'Sweep Mail.Send Grants and Correlate Sends',
    commandSample: 'Get-MgOauth2PermissionGrant -All | Where-Object { $_.Scope -match "Mail\\.Send" } | Select-Object ClientId, ConsentType, Scope\n\nOfficeActivity\n| where Operation == "Send"\n| summarize Sends=count() by UserId, tostring(AppAccessContext.ClientAppId)',
    commandOutputTitle: 'Sample Outbound App Send Summary',
    commandOutputSample: 'UserId                         ClientAppId      Sends\n------                         -----------      -----\nar.team@contoso-demo.invalid   sp-mailer-2041   38',
    triageSteps: [
      'Locate every app holding `Mail.Send` via delegated grants or application roles.',
      'Correlate `ClientAppId` across Purview `Send` events and Exchange Message Trace.',
      'Revoke unauthorized grants and disable the enterprise application.',
      'Notify impacted recipients if unapproved outbound emails were dispatched.'
    ],
    verificationChecklist: [
      'Unapproved `Mail.Send` grants purged from Entra ID.',
      'Outbound recipient scope documented from Exchange Message Trace.',
      'Approved mail automation restricted via Exchange RBAC scoping.'
    ],
    pitfalls: [
      'Blocking SMTP AUTH protects against legacy relays, not modern OAuth `Mail.Send` apps calling Microsoft Graph.'
    ],
    faqs: [
      { q: 'Can Mail.Send send mail even if MFA is enabled?', a: 'Yes, once an app holds an approved grant or app-only role.' },
      { q: 'Does Message Trace always show the ClientAppId?', a: 'Use Purview `Send` audit records alongside Message Trace to capture exact `AppAccessContext`.' },
      { q: 'How can IT limit legitimate notification apps?', a: 'Assign Exchange RBAC for Applications restricted to a single noreply mailbox.' }
    ]
  },
  {
    slug: 'files-readwrite-all-oauth-exfil-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'Files.ReadWrite.All OAuth Exfil Hunting',
    title: 'Hunting Files.ReadWrite.All OAuth Scope Access in SharePoint Logs',
    description: 'Detect risky Files.ReadWrite.All OAuth grants in Entra ID and correlate SharePoint or OneDrive download bursts in Purview UAL.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Files.ReadWrite.All OAuth hunting',
    mitreId: 'TA0009 / T1530',
    relatedRules: ['AV-005', 'AV-010'],
    readTime: '7 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'The Microsoft Graph Files.ReadWrite.All scope permits full read and write access to OneDrive and SharePoint documents within the granted user or tenant scope. Correlating Entra consent logs with Purview FileDownloaded and FileSyncDownloadedFull events by AppId identifies bulk cloud file access and flags over-scoped third-party integrations promptly.',
    intro: [
      'Third-party document viewers and cloud backup tools frequently request `Files.ReadWrite.All` even when narrower `Files.Read` or `Sites.Selected` access suffices. Broad permissions turn any unvetted app into a tenant-wide data risk.',
      'Combining Entra grant telemetry with SharePoint download baselines isolates genuine anomalies quickly.'
    ],
    deepDive: [
      'Look for `Files.ReadWrite.All` combined with `offline_access` on unverified multi-tenant apps. Pivot on `AppId` inside Purview `FileDownloaded`, `FileUploaded`, and `SharingSet` logs to verify accessed libraries.'
    ],
    scenario: [
      'AuditVane AV-010 highlighted a burst of `FileDownloaded` events on `legal.docs@contoso-demo.invalid` OneDrive files tied to a newly consented app holding `Files.ReadWrite.All` from `203.0.113.128`. Revoking the grant halted access immediately.'
    ],
    fieldTable: [
      ['Scope / AppRole.Value', 'Granted file access scope', 'Files.ReadWrite.All on unvetted app'],
      ['FileDownloaded / FileModified', 'Purview SharePoint operation', 'Sudden volume spike tied to AppId'],
      ['ApplicationId / ClientIP', 'App and network source in UAL', 'Matches Entra consent AppId'],
      ['Sites.Selected alternative', 'Least-privilege site scoping', 'Prefer over tenant-wide grants'],
      ['SharingSet / AnonymousLinkCreated', 'Follow-on sharing exposure', 'Check for unintended external links']
    ],
    comparisonTitle: 'Files.ReadWrite.All vs. Sites.Selected Governance',
    comparisonHeaders: ['Dimension', 'Files.ReadWrite.All', 'Sites.Selected'],
    comparisonRows: [
      ['Blast Radius', 'All accessible SharePoint/OneDrive files', 'Explicitly approved site collections only'],
      ['Approval Risk', 'High — broad tenant exposure', 'Scoped least-privilege design'],
      ['Audit Signal', 'AV-005 + AV-010 download bursts', 'Predictable single-site telemetry']
    ],
    jsonTitle: 'Sample SharePoint FileDownloaded Tied to OAuth App',
    jsonSample: '{\n  "CreationTime": "2026-12-14T10:25:18Z",\n  "Operation": "FileDownloaded",\n  "Workload": "OneDrive",\n  "UserId": "legal.docs@contoso-demo.invalid",\n  "ClientIP": "203.0.113.128",\n  "SourceFileName": "Vendor_Contracts_2026.pdf",\n  "ApplicationId": "7777ffff-0000-4000-8000-000000002042"\n}',
    jsonWalkthrough: [
      'Match `ApplicationId` inside Purview SharePoint/OneDrive records directly back to Entra `OAuth2PermissionGrant` entries.'
    ],
    commandTitle: 'Audit Files.ReadWrite.All Grants and Download Spikes',
    commandSample: 'Get-MgOauth2PermissionGrant -All | Where-Object { $_.Scope -match "Files\\.ReadWrite\\.All" } | Select-Object ClientId, ConsentType, Scope\n\nOfficeActivity\n| where Operation in ("FileDownloaded", "FileSyncDownloadedFull")\n| summarize Files=count() by UserId, ApplicationId',
    commandOutputTitle: 'Sample File Download Burst Output',
    commandOutputSample: 'UserId                            ApplicationId                        Files\n------                            -------------                        -----\nlegal.docs@contoso-demo.invalid   7777ffff-0000-4000-8000-000000002042 142',
    triageSteps: [
      'Enumerate every delegated grant and app role carrying `Files.ReadWrite.All`.',
      'Correlate `ApplicationId` in Purview SharePoint/OneDrive logs for downloads or edits.',
      'Check for newly created anonymous or external sharing links.',
      'Revoke unapproved grants and migrate legitimate integrations to `Sites.Selected`.'
    ],
    verificationChecklist: [
      'Unauthorized `Files.ReadWrite.All` grants removed.',
      'Affected documents scoped and reviewed for integrity or disclosure.',
      'Approved SharePoint apps migrated toward `Sites.Selected`.'
    ],
    pitfalls: [
      'OneDrive sync clients generate legitimate high `FileSyncDownloadedFull` counts; distinguish approved Microsoft sync client IDs from unfamiliar third-party GUIDs.'
    ],
    faqs: [
      { q: 'Does Files.ReadWrite.All expose SharePoint sites too?', a: 'Yes, delegated access covers sites the user can reach, and app-only covers tenant sites unless restricted.' },
      { q: 'What is the safest alternative for SharePoint app integrations?', a: 'Use `Sites.Selected` with explicit per-site read/write permissions.' },
      { q: 'Which AuditVane rule catches SharePoint download bursts?', a: 'Rule AV-010 flags download bursts and anonymous sharing links.' }
    ]
  },
  {
    slug: 'rolemanagement-readwrite-directory-abuse',
    layoutVariant: 'playbook',
    seoTitle: 'RoleManagement.ReadWrite.Directory Abuse',
    title: 'Monitoring RoleManagement.ReadWrite.Directory Grants in Entra ID',
    description: 'Detect Tier-0 RoleManagement.ReadWrite.Directory permissions on service principals to prevent silent directory role elevation.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'RoleManagement.ReadWrite.Directory Entra',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-14',
    updated: '2026-12-17',
    directAnswer: 'The Microsoft Graph RoleManagement.ReadWrite.Directory application permission lets a service principal manage Entra directory roles and PIM assignments—equivalent in privilege to Global Administrator governance. Any assignment, owner change, or credential update touching an app with this role requires immediate Tier-0 review and continuous SIEM alerting.',
    intro: [
      'Very few legitimate enterprise applications truly require `RoleManagement.ReadWrite.Directory`. Because it governs who holds administrative power across Microsoft Entra ID, it represents a Tier-0 permission.',
      'Defenders treat both the app granting event and every credential or ownership modification on that app as critical alerts.'
    ],
    deepDive: [
      'Track `Add app role assignment to service principal` for `RoleManagement.ReadWrite.Directory`, and continuously audit the owning automation group, secret hygiene, and `AADServicePrincipalSignInLogs` egress IPs.'
    ],
    scenario: [
      'A Tier-0 review surfaced an orphaned CI/CD service principal still holding `RoleManagement.ReadWrite.Directory` after project sunset. Rotating and removing the unneeded permission eliminated an unmonitored administrative control path.'
    ],
    fieldTable: [
      ['AppRole.Value', 'Critical directory role scope', 'RoleManagement.ReadWrite.Directory'],
      ['Target ServicePrincipal', 'Workload holding the role', 'Stale, broad, or unverified app'],
      ['App Owners', 'Principals managing the app', 'Individual non-Tier-0 accounts'],
      ['Credential additions', 'Secrets/certs/federated keys', 'Any change triggers Tier-0 alert'],
      ['Service Principal Sign-Ins', 'API token usage telemetry', 'Unexpected external IP address']
    ],
    comparisonTitle: 'Standard Automation App vs. Tier-0 Role-Management App',
    comparisonHeaders: ['Governance Control', 'Low-Privilege App', 'RoleManagement.ReadWrite.Directory'],
    comparisonRows: [
      ['Tier Classification', 'Standard workload', 'Tier-0 (Global Admin equivalent)'],
      ['Ownership', 'Standard engineering group', 'Protected Tier-0 privileged team'],
      ['Alert Sensitivity', 'Baseline monitoring', 'Immediate alert on any change']
    ],
    jsonTitle: 'Sample Tier-0 RoleManagement Permission Grant JSON',
    jsonSample: '{\n  "id": "dir-audit-2043",\n  "activityDateTime": "2026-12-14T19:02:11Z",\n  "activityDisplayName": "Add app role assignment to service principal",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "priv.admin@contoso-demo.invalid", "ipAddress": "192.0.2.250" } },\n  "targetResources": [{ "type": "ServicePrincipal", "displayName": "Microsoft Graph", "modifiedProperties": [{ "displayName": "AppRole.Value", "newValue": "RoleManagement.ReadWrite.Directory" }] }]\n}',
    jsonWalkthrough: [
      'Always treat `RoleManagement.ReadWrite.Directory` grants as equivalent to adding a permanent privileged administrator.'
    ],
    commandTitle: 'Alert on Tier-0 Directory Role App Grants in KQL',
    commandSample: 'AuditLogs\n| where OperationName == "Add app role assignment to service principal"\n| where tostring(TargetResources) has "RoleManagement.ReadWrite.Directory"\n| project TimeGenerated, InitiatedBy, TargetResources, Result',
    commandOutputTitle: 'Sample Tier-0 App Grant Alert',
    commandOutputSample: 'TimeGenerated        InitiatedBy                    AppRole\n-------------        -----------                    -------\n2026-12-14T19:02:11Z priv.admin@contoso-demo.invalid RoleManagement.ReadWrite.Directory',
    triageSteps: [
      'Escalate any unapproved `RoleManagement.ReadWrite.Directory` grant as Tier-0.',
      'Audit all owners, credentials, and federated trusts on the holder app.',
      'Check `AuditLogs` for subsequent `Add member to role` initiated by the app.',
      'Remove the permission or replace with narrower read-only governance roles.'
    ],
    verificationChecklist: [
      'Only vetted Tier-0 IAM automation holds this permission.',
      'Zero stale or unmanaged credentials remain on holder apps.',
      'Real-time alerts watch every role mutation initiated by apps.'
    ],
    pitfalls: [
      'PIM access reviews often miss service principals holding Tier-0 Graph roles—include them explicitly inside quarterly privileged reviews.'
    ],
    faqs: [
      { q: 'Does RoleManagement.ReadWrite.Directory include PIM updates?', a: 'Yes, it can manage role assignments and eligibility configurations across Entra.' },
      { q: 'Is Read-Only sufficient for auditing dashboards?', a: 'Yes, always assign `RoleManagement.Read.Directory` for reporting tools.' },
      { q: 'Which AuditVane rules map here?', a: 'AV-005 and AV-011 highlight app grants and privileged role mutations.' }
    ]
  },
  {
    slug: 'approleassignment-readwrite-all-escalation',
    layoutVariant: 'reference',
    seoTitle: 'AppRoleAssignment.ReadWrite.All Escalation',
    title: 'Auditing AppRoleAssignment.ReadWrite.All Grants in Entra ID',
    description: 'Protect Entra ID from indirect privilege escalation by monitoring AppRoleAssignment.ReadWrite.All permissions on applications.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'AppRoleAssignment.ReadWrite.All Entra',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'AppRoleAssignment.ReadWrite.All lets a service principal assign any application permission—including high-privilege Microsoft Graph roles—to itself or other service principals. Because it indirectly grants full tenant control, Entra security teams classify every app holding it as Tier-0 and alert on all related grants, credential updates, and sign-in anomalies.',
    intro: [
      'Security audits frequently flag `RoleManagement.ReadWrite.Directory` while overlooking `AppRoleAssignment.ReadWrite.All`. Yet the ability to grant arbitrary Graph app roles carries equal Tier-0 impact.',
      'Tracking this permission explicitly prevents silent indirect privilege escalation pathways.'
    ],
    deepDive: [
      'Inventory all applications holding `AppRoleAssignment.ReadWrite.All` and alert whenever any service principal initiates `Add app role assignment to service principal` outside vetted infrastructure-as-code windows.'
    ],
    scenario: [
      'During quarterly app hygiene review, `Onboarding-Bot` retained `AppRoleAssignment.ReadWrite.All` from an older pilot. Security reduced it to scoped group assignments, closing an indirect tenant-wide elevation path.'
    ],
    fieldTable: [
      ['AppRole.Value', 'Granted permission identifier', 'AppRoleAssignment.ReadWrite.All'],
      ['initiatedBy.app', 'App assigning other app roles', 'Unexpected non-CI principal'],
      ['Holder app owners', 'Accounts managing the app', 'Non-Tier-0 individual owners'],
      ['Credential hygiene', 'Secret/cert rotation posture', 'Long-lived static client secrets'],
      ['Audit frequency', 'Review cadence', 'Required in Tier-0 access reviews']
    ],
    comparisonTitle: 'Direct Role Assignment vs. Indirect Escalation Scope',
    comparisonHeaders: ['Scope', 'Visible Direct Impact', 'Indirect Capability'],
    comparisonRows: [
      ['Mail.Read', 'Reads mailbox content', 'Scoped strictly to mail APIs'],
      ['AppRoleAssignment.ReadWrite.All', 'Manages app role assignments', 'Can grant arbitrary Graph app roles'],
      ['Governance Requirement', 'Standard review', 'Tier-0 strict change control']
    ],
    jsonTitle: 'Sample AppRoleAssignment.ReadWrite.All Grant Record',
    jsonSample: '{\n  "id": "dir-audit-2044",\n  "activityDateTime": "2026-12-15T09:10:00Z",\n  "activityDisplayName": "Add app role assignment to service principal",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "cloud.admin@contoso-demo.invalid", "ipAddress": "198.51.100.24" } },\n  "targetResources": [{ "type": "ServicePrincipal", "displayName": "Microsoft Graph", "modifiedProperties": [{ "displayName": "AppRole.Value", "newValue": "AppRoleAssignment.ReadWrite.All" }] }]\n}',
    jsonWalkthrough: [
      'Classify any Service Principal holding `AppRoleAssignment.ReadWrite.All` directly in your Tier-0 identity watchlist.'
    ],
    commandTitle: 'Audit App-Initiated Role Assignment Events',
    commandSample: 'AuditLogs\n| where OperationName == "Add app role assignment to service principal"\n| where isnotempty(InitiatedBy.app.displayName)\n| project TimeGenerated, AppActor=InitiatedBy.app.displayName, TargetResources, Result',
    commandOutputTitle: 'Sample App-Driven Grant Output',
    commandOutputSample: 'TimeGenerated        AppActor        TargetResource\n-------------        --------        --------------\n2026-12-15T09:10:00Z Onboarding-Bot  Microsoft Graph',
    triageSteps: [
      'Verify business justification for every app holding `AppRoleAssignment.ReadWrite.All`.',
      'Inspect `AuditLogs` for any role assignments initiated by those apps.',
      'Restrict ownership strictly to Tier-0 security or platform teams.',
      'Remove unneeded grants and monitor holder apps continuously.'
    ],
    verificationChecklist: [
      'All apps holding this scope documented in Tier-0 inventory.',
      'Zero unexpected app-initiated Graph role assignments detected.',
      'Alerts configured on credential and ownership edits for holder apps.'
    ],
    pitfalls: [
      'Automated IAM tools sometimes request write permissions for simple reporting; validate exact API endpoints before approving.'
    ],
    faqs: [
      { q: 'Why is AppRoleAssignment.ReadWrite.All treated as Tier-0?', a: 'Because it can assign high-privilege application permissions to any service principal.' },
      { q: 'Can standard users approve this scope?', a: 'No; Global Admin or Privileged Role Admin consent is required.' },
      { q: 'What read-only scope supports inventory audits?', a: 'Use `Application.Read.All` for read-only discovery.' }
    ]
  },
  {
    slug: 'application-readwrite-all-hijacking-chain',
    layoutVariant: 'playbook',
    seoTitle: 'Application.ReadWrite.All Hijacking Chain',
    title: 'Auditing Application.ReadWrite.All Permissions Across Entra Apps',
    description: 'Monitor Application.ReadWrite.All grants and changes to protect privileged App Registrations from unauthorized credential edits.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Application.ReadWrite.All Entra audit',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-15',
    updated: '2026-12-18',
    directAnswer: 'The Microsoft Graph Application.ReadWrite.All scope authorizes an application to create, update, or add credentials onto any App Registration or Service Principal in the tenant. Monitoring holders of this permission—and preferring Application.ReadWrite.OwnedBy for automated CI/CD pipelines—dramatically narrows credential management blast radius across Microsoft Entra ID.',
    intro: [
      'Many DevOps teams request `Application.ReadWrite.All` for pipelines that only need to update one or two apps. Granting tenant-wide write authority lets a single pipeline manage every privileged application in the directory.',
      'Replacing broad permissions with `Application.ReadWrite.OwnedBy` enforces clean least privilege.'
    ],
    deepDive: [
      'Review `initiatedBy.app` across `Update application`, `Add service principal credentials`, and `Add owner to application` logs. Flag any app touching applications outside its assigned business unit.'
    ],
    scenario: [
      'An inventory audit identified a staging pipeline holding `Application.ReadWrite.All` alongside broad credential management capability. Migrating the pipeline to `Application.ReadWrite.OwnedBy` scoped strictly to staging apps eliminated unnecessary tenant-wide risk.'
    ],
    fieldTable: [
      ['AppRole.Value', 'Tenant-wide app write permission', 'Application.ReadWrite.All'],
      ['initiatedBy.app', 'Pipeline or automation identity', 'Editing unrelated Tier-0 apps'],
      ['OwnedBy alternative', 'Least-privilege Graph permission', 'Application.ReadWrite.OwnedBy'],
      ['Credential edits', 'Secrets/certs added by app', 'Cross-app modification alert'],
      ['Holder ownership', 'Stewards controlling the app', 'Locked to platform security group']
    ],
    comparisonTitle: 'Application.ReadWrite.All vs. Application.ReadWrite.OwnedBy',
    comparisonHeaders: ['Attribute', 'ReadWrite.All', 'ReadWrite.OwnedBy'],
    comparisonRows: [
      ['Apps Modifiable', 'Every app & SP in tenant', 'Only apps explicitly owned'],
      ['Risk Profile', 'High (cross-app control)', 'Scoped least privilege'],
      ['Ideal Use Case', 'Rare central IAM platforms', 'Standard CI/CD deployment jobs']
    ],
    jsonTitle: 'Sample App-Driven Credential Update Record',
    jsonSample: '{\n  "id": "dir-audit-2045",\n  "activityDateTime": "2026-12-15T21:14:33Z",\n  "activityDisplayName": "Add service principal credentials",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "app": { "displayName": "Staging-CI-Pipeline", "servicePrincipalId": "sp-ci-2045" } },\n  "targetResources": [{ "type": "ServicePrincipal", "displayName": "Prod-Finance-Connector" }]\n}',
    jsonWalkthrough: [
      'Notice a staging automation app modifying a production finance connector—a textbook signal caught by comparing `initiatedBy.app` with `targetResources`.'
    ],
    commandTitle: 'Hunt Cross-App Modifications by Service Principals',
    commandSample: 'AuditLogs\n| where OperationName has_any ("Update application", "credentials", "owner")\n| where isnotempty(InitiatedBy.app.displayName)\n| project TimeGenerated, AppActor=InitiatedBy.app.displayName, OperationName, Target=TargetResources[0].displayName',
    commandOutputTitle: 'Sample Cross-App Audit Output',
    commandOutputSample: 'TimeGenerated        AppActor            OperationName                     Target\n-------------        --------            -------------                     ------\n2026-12-15T21:14:33Z Staging-CI-Pipeline Add service principal credentials Prod-Finance-Connector',
    triageSteps: [
      'List all applications granted `Application.ReadWrite.All`.',
      'Audit which apps each service principal modified over the past 30 days.',
      'Migrate single-team pipelines to `Application.ReadWrite.OwnedBy`.',
      'Alert whenever non-platform apps modify Tier-0 production applications.'
    ],
    verificationChecklist: [
      'Broad `Application.ReadWrite.All` grants justified or downgraded.',
      'No unexpected cross-app credential edits found in audit logs.',
      'Platform automation uses scoped federated credentials.'
    ],
    pitfalls: [
      'An app holding `Application.ReadWrite.OwnedBy` must still be assigned strictly as owner on non-privileged apps only.'
    ],
    faqs: [
      { q: 'Does Application.ReadWrite.All let an app manage credentials on other apps?', a: 'Yes, it grants write access across tenant application objects.' },
      { q: 'What is recommended for DevOps pipelines?', a: 'Use `Application.ReadWrite.OwnedBy` scoped to explicitly owned applications.' },
      { q: 'Does AuditVane flag credential additions from apps too?', a: 'Yes, rule AV-005 catches credential additions regardless of initiator type.' }
    ]
  },
  {
    slug: 'directory-readwrite-all-lateral-movement',
    layoutVariant: 'hunting',
    seoTitle: 'Directory.ReadWrite.All Lateral Movement',
    title: 'Hunting Directory.ReadWrite.All Permission Risk in Entra Audit Logs',
    description: 'Audit Directory.ReadWrite.All grants in Entra ID to spot overly broad user, group, and object write authority across the tenant.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Directory.ReadWrite.All Entra audit',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'Directory.ReadWrite.All grants broad read and write control over users, groups, applications, and devices across Microsoft Entra ID. Reviewing every delegated and application grant carrying this legacy catch-all scope—and replacing it with granular permissions like GroupMember.ReadWrite.All or User.Read.All—significantly reduces unnecessary directory-wide blast radius and audit noise.',
    intro: [
      'Older scripts and third-party SaaS connectors frequently ask for `Directory.ReadWrite.All` out of convenience. In modern Entra architectures, granular least-privilege permissions eliminate that catch-all footprint.',
      'Monitoring who holds `Directory.ReadWrite.All` protects user profiles, groups, and non-role-assignable policy groupings alike.'
    ],
    deepDive: [
      'Review both `OAuth2PermissionGrant` and `AppRoleAssignments` for `Directory.ReadWrite.All`. Track all directory write operations initiated by those apps for anomalous user, group, or device modifications.'
    ],
    scenario: [
      'An HR sync tool migrated years earlier still carried `Directory.ReadWrite.All` despite only reading departments and managers. Downgrading the app to `User.Read.All` preserved reporting while removing broad tenant write exposure.'
    ],
    fieldTable: [
      ['Scope / AppRole.Value', 'Catch-all directory write scope', 'Directory.ReadWrite.All on legacy app'],
      ['initiatedBy.app', 'Service principal executing writes', 'Modifying unrelated groups or devices'],
      ['Granular alternative', 'Narrow Graph replacement scope', 'User.Read.All or Group.Read.All'],
      ['ConsentType', 'User vs. tenant-wide approval', 'AllPrincipals broadens entire tenant'],
      ['Sign-in baseline', 'Expected source IPs & volume', 'Spike outside HR/IAM sync schedule']
    ],
    comparisonTitle: 'Catch-All Directory.ReadWrite.All vs. Granular Scopes',
    comparisonHeaders: ['Factor', 'Directory.ReadWrite.All', 'Granular Graph Permissions'],
    comparisonRows: [
      ['Object Coverage', 'Users, groups, devices, apps', 'Only required object type'],
      ['Risk Surface', 'Excessive lateral write reach', 'Contained least-privilege boundary'],
      ['Audit Clarity', 'Hard to infer intended behavior', 'Clear purpose during reviews']
    ],
    jsonTitle: 'Sample Directory.ReadWrite.All App Role Audit Record',
    jsonSample: '{\n  "id": "dir-audit-2046",\n  "activityDateTime": "2026-12-16T08:30:19Z",\n  "activityDisplayName": "Add app role assignment to service principal",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "iam.admin@contoso-demo.invalid", "ipAddress": "192.0.2.91" } },\n  "targetResources": [{ "type": "ServicePrincipal", "displayName": "Microsoft Graph", "modifiedProperties": [{ "displayName": "AppRole.Value", "newValue": "Directory.ReadWrite.All" }] }]\n}',
    jsonWalkthrough: [
      'Challenge every new `Directory.ReadWrite.All` request to justify why narrower Graph scopes cannot meet the business requirement.'
    ],
    commandTitle: 'Audit Apps Holding Directory.ReadWrite.All',
    commandSample: 'Get-MgOauth2PermissionGrant -All | Where-Object { $_.Scope -match "Directory\\.ReadWrite\\.All" } | Select-Object ClientId, ConsentType, Scope\n\nAuditLogs\n| where OperationName has "Directory" or isnotempty(InitiatedBy.app.displayName)\n| summarize Ops=count() by tostring(InitiatedBy.app.displayName), OperationName',
    commandOutputTitle: 'Sample Directory Write Activity Output',
    commandOutputSample: 'AppName         OperationName        Ops\n-------         -------------        ---\nLegacy-HR-Tool  Update user          18',
    triageSteps: [
      'Enumerate every delegated and app-only grant using `Directory.ReadWrite.All`.',
      'Review 30 days of `AuditLogs` to identify which API actions the app actually uses.',
      'Work with owners to downgrade to minimal read or scoped write permissions.',
      'Alert on any `Directory.ReadWrite.All` grant approved outside architecture review.'
    ],
    verificationChecklist: [
      'Legacy apps evaluated and downgraded where supported.',
      'Remaining holders documented with owners and compensating monitoring.',
      'No anomalous group or user mutations detected.'
    ],
    pitfalls: [
      'Note that `Directory.ReadWrite.All` alone does not update role-assignable groups or privileged roles, yet it can still alter CA target groups and user metadata.'
    ],
    faqs: [
      { q: 'Why does Microsoft discourage Directory.ReadWrite.All?', a: 'Granular scopes better enforce least privilege and simplify security audits.' },
      { q: 'Can existing apps be migrated safely?', a: 'Yes; audit actual Graph API usage first, test scoped permissions in staging, then swap.' },
      { q: 'Does AuditVane surface risky app grants?', a: 'Yes, rule AV-005 highlights directory audit consent and app role events.' }
    ]
  },
  {
    slug: 'policy-readwrite-conditionalaccess-abuse',
    layoutVariant: 'playbook',
    seoTitle: 'Policy.ReadWrite.ConditionalAccess Abuse',
    title: 'Auditing Policy.ReadWrite.ConditionalAccess Permissions in Entra',
    description: 'Monitor Policy.ReadWrite.ConditionalAccess app grants and edits to prevent unauthorized weakening of Conditional Access controls.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Policy.ReadWrite.ConditionalAccess Entra',
    mitreId: 'TA0005 / T1562',
    relatedRules: ['AV-005', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-19',
    directAnswer: 'The Microsoft Graph Policy.ReadWrite.ConditionalAccess permission allows an application to create, modify, or delete Entra Conditional Access policies programmatically. Organizations limit this scope strictly to vetted policy-as-code pipelines and alert on any unapproved grant or policy update initiated by a service principal outside scheduled deployments.',
    intro: [
      'Managing Conditional Access as code improves consistency, version control, and rollback speed. However, the underlying `Policy.ReadWrite.ConditionalAccess` permission carries tenant-wide security control authority.',
      'Combining permission audits with app-initiated policy change monitoring keeps automation trustworthy.'
    ],
    deepDive: [
      'Compare `initiatedBy.app` inside `Add/Update/Delete conditional access policy` events against the approved deployment pipeline. Always require `Policy.Read.All` rather than write access for posture-reporting dashboards.'
    ],
    scenario: [
      'A CSPM reporting connector requested `Policy.ReadWrite.ConditionalAccess` during onboarding. Security denied the write scope and issued `Policy.Read.All` instead, retaining full posture visibility without granting policy mutation power.'
    ],
    fieldTable: [
      ['AppRole.Value', 'CA policy write permission', 'Policy.ReadWrite.ConditionalAccess'],
      ['initiatedBy.app', 'Service principal editing CA', 'Unknown or non-pipeline actor'],
      ['Policy.Read.All alternative', 'Read-only posture reporting', 'Preferred for dashboards & auditors'],
      ['Modified policy state', 'Before/after JSON snapshot', 'Disabled or excluded unexpectedly'],
      ['Deployment window', 'CI/CD release schedule', 'Out-of-band automated modification']
    ],
    comparisonTitle: 'Policy.ReadWrite.ConditionalAccess vs. Policy.Read.All',
    comparisonHeaders: ['Capability', 'Policy.Read.All', 'Policy.ReadWrite.ConditionalAccess'],
    comparisonRows: [
      ['Reporting & Drift Detection', 'Full visibility', 'Full visibility'],
      ['Modify / Disable Policies', 'Blocked', 'Allowed tenant-wide'],
      ['Recommended Holder', 'SIEM / CSPM / Audit tools', 'Approved IaC pipeline only']
    ],
    jsonTitle: 'Sample App-Initiated Conditional Access Update',
    jsonSample: '{\n  "id": "dir-audit-2047",\n  "activityDateTime": "2026-12-16T14:20:08Z",\n  "activityDisplayName": "Update conditional access policy",\n  "category": "Policy",\n  "result": "success",\n  "initiatedBy": { "app": { "displayName": "CA-Deploy-Pipeline", "servicePrincipalId": "sp-ca-2047" } },\n  "targetResources": [{ "type": "Policy", "displayName": "Require-Compliant-Device", "modifiedProperties": [{ "displayName": "ConditionalAccessPolicy", "oldValue": "{\\"state\\":\\"enabled\\"}", "newValue": "{\\"state\\":\\"disabled\\"}" }] }]\n}',
    jsonWalkthrough: [
      'Verify every app-driven policy state flip maps directly to an approved pull request and release commit.'
    ],
    commandTitle: 'Audit App-Driven Conditional Access Changes',
    commandSample: 'AuditLogs\n| where OperationName has "conditional access policy"\n| where isnotempty(InitiatedBy.app.displayName)\n| project TimeGenerated, AppActor=InitiatedBy.app.displayName, OperationName, Policy=TargetResources[0].displayName',
    commandOutputTitle: 'Sample Pipeline Policy Change Output',
    commandOutputSample: 'TimeGenerated        AppActor            OperationName                     Policy\n-------------        --------            -------------                     ------\n2026-12-16T14:20:08Z CA-Deploy-Pipeline  Update conditional access policy  Require-Compliant-Device',
    triageSteps: [
      'Inventory all service principals holding `Policy.ReadWrite.ConditionalAccess`.',
      'Require `Policy.Read.All` for monitoring and compliance vendors.',
      'Reconcile every app-driven policy update against version-control PR history.',
      'Alert immediately on policy disables or new exclusions outside pipeline windows.'
    ],
    verificationChecklist: [
      'Only approved IaC deployment identities retain write scope.',
      'Pull-request approvals enforced before automated policy changes.',
      'Current CA policy JSON exported to immutable backup storage.'
    ],
    pitfalls: [
      'Do not forget `Policy.ReadWrite.ConditionalAccess` may be granted as either Delegated or Application permission—check both grant stores.'
    ],
    faqs: [
      { q: 'Does Policy.ReadWrite.ConditionalAccess also edit Named Locations?', a: 'Trusted location updates tie closely to CA scope; monitor Named Location logs too.' },
      { q: 'Can reporting tools run read-only?', a: 'Yes, `Policy.Read.All` covers drift detection and posture audits.' },
      { q: 'Which AuditVane rule highlights CA anomalies?', a: 'AV-006 monitors Conditional Access failures and related anomalies.' }
    ]
  },
  {
    slug: 'administrative-unit-scope-bypass-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Administrative Unit Scope Bypass Forensics',
    title: 'Auditing Administrative Unit Scope Changes in Entra ID Logs',
    description: 'Track Entra ID Administrative Unit membership and scoped role edits to catch delegated boundary drift or unintended admin scope.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'Administrative Unit Entra audit logs',
    mitreId: 'TA0004 / T1098',
    relatedRules: ['AV-011'],
    readTime: '6 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'Administrative Units (AUs) restrict delegated Entra ID administrators to managing only specific regional or departmental users and groups. Auditing AU membership changes, restricted-management toggles, and scoped role assignments catches unintended scope expansion—ensuring local helpdesk admins never gain administrative reach over corporate or privileged accounts.',
    intro: [
      'Delegated administration relies on Administrative Units to contain regional helpdesk rights safely. If a sensitive account moves into a regional AU—or a regional admin receives an unscoped role—isolation breaks.',
      'Monitoring AU configuration events preserves strict administrative boundaries over time.'
    ],
    deepDive: [
      'Verify `isMemberManagementRestricted` on Restricted Management Administrative Units (RMAUs) guarding Tier-0 accounts, and watch `Add member to administrative unit` or `Add scoped member to role` for cross-boundary errors.'
    ],
    scenario: [
      'An audit check caught `Add member to administrative unit` placing `exec.cfo@contoso-demo.invalid` inside `Regional-Helpdesk-AU` initiated by `iam.ops@contoso-demo.invalid` from `203.0.113.155`. Removing the executive immediately protected the account from unintended delegated password resets.'
    ],
    fieldTable: [
      ['activityDisplayName', 'AU membership or role update', 'Add member / Add scoped member to role'],
      ['AdministrativeUnit name', 'Boundary container updated', 'Executive or Tier-0 RMAU modified'],
      ['isMemberManagementRestricted', 'RMAU protection toggle', 'Disabled or modified unexpectedly'],
      ['targetResources', 'User/group entering AU', 'Executive or privileged account included'],
      ['initiatedBy', 'Admin editing boundary', 'Outside IAM governance team']
    ],
    comparisonTitle: 'Standard AU vs. Restricted Management AU (RMAU)',
    comparisonHeaders: ['Control', 'Standard AU', 'Restricted Management AU'],
    comparisonRows: [
      ['Tenant-Wide Admin Access', 'Still manageable by tenant admins', 'Blocked for unassigned tenant admins'],
      ['Ideal Target', 'Regional branch employees', 'Executives, Tier-0, & sensitive groups'],
      ['Audit Priority', 'Track scope drift', 'Critical alert on any membership edit']
    ],
    jsonTitle: 'Sample Administrative Unit Membership Update JSON',
    jsonSample: '{\n  "id": "dir-audit-2048",\n  "activityDateTime": "2026-12-17T10:11:45Z",\n  "activityDisplayName": "Add member to administrative unit",\n  "category": "DirectoryManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "iam.ops@contoso-demo.invalid", "ipAddress": "203.0.113.155" } },\n  "targetResources": [{ "type": "AdministrativeUnit", "displayName": "Regional-Helpdesk-AU" }, { "type": "User", "userPrincipalName": "exec.cfo@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Compare entering users against executive and privileged role rosters to catch boundary overlap immediately.'
    ],
    commandTitle: 'Audit Administrative Unit Changes in KQL',
    commandSample: 'AuditLogs\n| where OperationName has "administrative unit" or OperationName == "Add scoped member to role"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result',
    commandOutputTitle: 'Sample AU Audit Output',
    commandOutputSample: 'TimeGenerated        OperationName                     TargetAU              User\n-------------        -------------                     --------              ----\n2026-12-17T10:11:45Z Add member to administrative unit Regional-Helpdesk-AU  exec.cfo@contoso-demo.invalid',
    triageSteps: [
      'Review any privileged or executive user added to regional Administrative Units.',
      'Audit scoped role assignments to ensure administrators match intended departments.',
      'Verify RMAUs protect Tier-0 assets with `isMemberManagementRestricted = true`.',
      'Remove misassigned members and alert on future RMAU changes.'
    ],
    verificationChecklist: [
      'Executive and Tier-0 accounts excluded from regional helpdesk AUs.',
      'Scoped role holders match regional IAM rosters.',
      'Alerts active for RMAU membership and role edits.'
    ],
    pitfalls: [
      'Dynamic Administrative Units can pull in sensitive accounts automatically if attribute rules omit exclusion filters.'
    ],
    faqs: [
      { q: 'Does an RMAU block Global Administrators from reading objects?', a: 'No; Global Admins retain read visibility while routine write actions remain scoped.' },
      { q: 'Why watch Add scoped member to role closely?', a: 'It reveals which admins gain authority inside each regional or restricted unit.' },
      { q: 'Can AUs scope dynamic groups?', a: 'Yes, carefully audit membership rules to prevent accidental inclusion.' }
    ]
  },
  {
    slug: 'multi-tenant-app-consent-attack-detection',
    layoutVariant: 'hunting',
    seoTitle: 'Multi-Tenant App Consent Attack Detection',
    title: 'Detecting Multi-Tenant OAuth App Consent Risks in Entra Audit Logs',
    description: 'Identify risky external multi-tenant OAuth apps entering Entra ID by correlating Add service principal, home tenant ID, and scopes.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'multi-tenant app consent detection Entra',
    mitreId: 'TA0006 / T1528',
    relatedRules: ['AV-005', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-18',
    updated: '2026-12-20',
    directAnswer: 'Multi-tenant OAuth applications hosted in external Entra tenants enter your directory automatically the first time a user consents, logging "Add service principal", "Consent to application", and "Add OAuth2PermissionGrant". Hunting newly added apps with foreign AppOwnerOrganizationId, unverified publishers, and Mail/Files scopes isolates illicit consent phishing quickly.',
    intro: [
      'Multi-tenant architecture powers legitimate SaaS ecosystems—and simultaneously allows external unvetted apps to prompt employees with genuine Microsoft login screens.',
      'Tracking external `AppOwnerOrganizationId` values helps separate trusted SaaS vendors from sudden shadow-IT or phishing apps.'
    ],
    deepDive: [
      'Correlate newly created Service Principals where `AppOwnerOrganizationId` differs from both your tenant GUID and Microsoft’s first-party tenant ID. Prioritize apps requesting `offline_access` with mail or document scopes.'
    ],
    scenario: [
      'SOC hunting in AuditVane AV-005 noticed an unverified external app from an unfamiliar `AppOwnerOrganizationId` consented by `hr.recruiter@contoso-demo.invalid` via `198.51.100.241`. Disabling the Service Principal and deleting the grant contained exposure before bulk reads occurred.'
    ],
    fieldTable: [
      ['AppOwnerOrganizationId', 'Home tenant hosting the app', 'Differs from org & Microsoft tenant IDs'],
      ['Publisher verification', 'MPN verified badge status', 'Unverified publisher requesting broad data'],
      ['ConsentContext.Scope', 'Delegated permissions granted', 'Mail.*, Files.*, or offline_access'],
      ['ConsentContext.IsAdminConsent', 'Tenant-wide vs. single user', 'True requires urgent tenant audit'],
      ['ServicePrincipalSignInLogs', 'Token activity after consent', 'Foreign VPS IPs calling Graph']
    ],
    comparisonTitle: 'Trusted SaaS Multi-Tenant App vs. Suspicious Consent App',
    comparisonHeaders: ['Signal', 'Approved Enterprise SaaS', 'Unapproved Multi-Tenant App'],
    comparisonRows: [
      ['Publisher Status', 'Verified vendor & IT review', 'Unverified or brand-new publisher'],
      ['Onboarding Channel', 'Admin gallery & SSO ticket', 'Ad hoc user link click'],
      ['Requested Scopes', 'Minimal SSO profile scopes', 'Broad Mail/Files + offline_access']
    ],
    jsonTitle: 'Sample External Multi-Tenant Consent Audit Record',
    jsonSample: '{\n  "id": "dir-audit-2049",\n  "activityDateTime": "2026-12-18T15:40:12Z",\n  "activityDisplayName": "Consent to application",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "hr.recruiter@contoso-demo.invalid", "ipAddress": "198.51.100.241" } },\n  "targetResources": [{ "displayName": "Secure-Docs-Viewer", "modifiedProperties": [{ "displayName": "ConsentContext.Scope", "newValue": "Mail.Read Files.Read offline_access" }] }]\n}',
    jsonWalkthrough: [
      'Always resolve the target app’s `AppOwnerOrganizationId` and publisher metadata rather than trusting `displayName` strings alone.'
    ],
    commandTitle: 'List External Multi-Tenant Service Principals',
    commandSample: '$myTenant = (Get-MgContext).TenantId\nGet-MgServicePrincipal -All | Where-Object { $_.AppOwnerOrganizationId -ne $myTenant -and $_.ServicePrincipalType -eq "Application" } | Sort-Object CreatedDateTime -Descending | Select-Object -First 20 DisplayName, AppId, AppOwnerOrganizationId, VerifiedPublisher',
    commandOutputTitle: 'Sample External App Inventory',
    commandOutputSample: 'DisplayName         AppId                                AppOwnerOrganizationId\n-----------         -----                                ----------------------\nSecure-Docs-Viewer  8888aaaa-0000-4000-8000-000000002049 9999bbbb-0000-4000-8000-00000000ext1',
    triageSteps: [
      'Filter AV-005 findings for new `Add service principal` and `Consent to application` events.',
      'Check `AppOwnerOrganizationId` and verified publisher metadata.',
      'Audit exact granted scopes and check Purview for `ClientAppId` data access.',
      'Disable unapproved apps, revoke grants, and enforce Admin Consent Workflow.'
    ],
    verificationChecklist: [
      'Malicious or unapproved multi-tenant Service Principals removed.',
      'Impacted user mailboxes and OneDrive items inspected.',
      'User consent restricted to admin approval or low-risk verified scopes.'
    ],
    pitfalls: [
      'Display names are freely customizable by external app developers—always pivot on `AppId` and `AppOwnerOrganizationId`.'
    ],
    faqs: [
      { q: 'Does Entra block unverified multi-tenant apps automatically?', a: 'Only if tenant user consent policies explicitly require verified publishers or admin approval.' },
      { q: 'Can multi-tenant apps be converted to Admin-Consent-Only?', a: 'Yes, disabling self-service user consent routes requests through Admin Consent Workflow.' },
      { q: 'Which AuditVane rule catches consent events?', a: 'Rule AV-005 flags consent, grants, and service principal additions.' }
    ]
  },
  {
    slug: 'verified-publisher-spoofing-oauth-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Verified Publisher Spoofing OAuth Forensics',
    title: 'Evaluating Publisher Verification Signals in OAuth Audit Forensics',
    description: 'Validate Entra ID verifiedPublisher IDs, app age, and permission scope drift rather than trusting OAuth consent badges alone.',
    pillar: 'oauth-identity',
    pillarLabel: 'OAuth & Identity Persistence',
    primaryKeyword: 'verified publisher OAuth Entra logs',
    mitreId: 'TA0006 / T1528',
    relatedRules: ['AV-005'],
    readTime: '6 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'Entra ID publisher verification confirms a Microsoft AI Cloud Partner Program ID linked to an app registration, yet it does not guarantee safety against compromised vendor apps or deceptive lookalike names. SOC analysts verify exact verifiedPublisherId, domain ownership, creation date, and permission scope drift inside audit logs rather than relying on the badge alone.',
    intro: [
      'Setting user consent to "verified publishers only" dramatically reduces casual consent spam, yet a blue checkmark should never substitute for due diligence on high-privilege permissions.',
      'Evaluating publisher IDs alongside app reputation and scope creep catches subtle OAuth supply-chain risks.'
    ],
    deepDive: [
      'Check `verifiedPublisher.verifiedPublisherId`, `addedDateTime`, and whether an existing trusted app suddenly requests broader Graph scopes like `Mail.ReadWrite` or `Files.ReadWrite.All` during a fresh consent prompt.'
    ],
    scenario: [
      'An administrator reviewing an approval request noticed an app carrying a verified publisher badge with a lookalike name unrelated to the vendor domain. Checking `verifiedPublisherId` and newly added `Mail.Read` scopes stopped approval before tenant-wide consent occurred.'
    ],
    fieldTable: [
      ['verifiedPublisher.displayName', 'Registered partner legal name', 'Does not match app displayName brand'],
      ['verifiedPublisherId', 'Microsoft Partner ID (MPN)', 'New or unvetted partner identifier'],
      ['addedDateTime', 'When badge was attached', 'Very recent verification before request'],
      ['AppId / Home tenant', 'Global identifier & owner org', 'Mismatch with known official vendor'],
      ['Scope delta', 'Permissions requested over time', 'Sudden expansion to Mail/Files scopes']
    ],
    comparisonTitle: 'Verified Badge Alone vs. Full Vendor Verification',
    comparisonHeaders: ['Check', 'Badge-Only Assumption', 'Defense-in-Depth Validation'],
    comparisonRows: [
      ['Publisher Identity', 'Assumes blue check means trusted', 'Matches official vendor MPN & domain'],
      ['Permission Review', 'Approves broad scopes blindly', 'Enforces minimal required scopes'],
      ['Lifecycle Monitoring', 'Never re-checked after install', 'Alerts on scope or cert changes']
    ],
    jsonTitle: 'Sample Verified Publisher Metadata Check',
    jsonSample: '{\n  "id": "dir-audit-2050",\n  "activityDateTime": "2026-12-19T16:12:30Z",\n  "activityDisplayName": "Consent to application",\n  "category": "ApplicationManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "app.reviewer@contoso-demo.invalid", "ipAddress": "192.0.2.244" } },\n  "targetResources": [{ "displayName": "Cloud-PDF-Tools", "modifiedProperties": [{ "displayName": "VerifiedPublisherId", "newValue": "1234567" }, { "displayName": "ConsentContext.Scope", "newValue": "User.Read Mail.Read" }] }]\n}',
    jsonWalkthrough: [
      'Verify that partner ID `1234567` legitimately matches the vendor owning the advertised product before approving `Mail.Read`.'
    ],
    commandTitle: 'Audit Verified Publisher Metadata via Graph',
    commandSample: 'Get-MgServicePrincipal -All | Where-Object { $null -ne $_.VerifiedPublisher.VerifiedPublisherId } | Select-Object DisplayName, AppId, @{N="Publisher";E={$_.VerifiedPublisher.DisplayName}}, @{N="MPN";E={$_.VerifiedPublisher.VerifiedPublisherId}}',
    commandOutputTitle: 'Sample Verified Publisher Inventory',
    commandOutputSample: 'DisplayName      AppId                                Publisher              MPN\n-----------      -----                                ---------              ---\nCloud-PDF-Tools  0000aaaa-0000-4000-8000-000000002050 Unrelated Holdings LLC 1234567',
    triageSteps: [
      'Cross-check `verifiedPublisher.displayName` against the advertised app brand and official vendor site.',
      'Inspect `addedDateTime` and `AppOwnerOrganizationId` for newly onboarded external apps.',
      'Review requested Graph scopes independently of publisher verification status.',
      'Require admin consent for Mail, Files, and Directory scopes even on verified apps.'
    ],
    verificationChecklist: [
      'Approved SaaS apps mapped to official vendor MPN IDs and AppIds.',
      'Admin consent policy excludes sensitive Graph scopes from user self-service.',
      'Scope expansion events monitored via Entra audit alerts.'
    ],
    pitfalls: [
      'Even a legitimate verified publisher account can experience upstream compromise; continuous `ServicePrincipalSignInLogs` monitoring remains essential.'
    ],
    faqs: [
      { q: 'Does Microsoft verify code security before issuing a publisher badge?', a: 'No; publisher verification confirms partner identity, not full application security auditing.' },
      { q: 'Should user consent allow Mail.Read for verified publishers?', a: 'No; exclude Mail, Files, and Directory scopes from user consent policies.' },
      { q: 'Which field uniquely identifies a vendor app?', a: 'Use the combination of `AppId` and `AppOwnerOrganizationId` rather than display name.' }
    ]
  }
];

export const PILLAR_3_EXT_A = [
  {
    slug: 'aadsts50053-entra-smart-lockout-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'AADSTS50053 Smart Lockout Forensics Guide',
    title: 'AADSTS50053 Forensics: Investigating Entra ID Smart Lockout Sign-In Blocks',
    description: 'Diagnose AADSTS50053 Smart Lockout events in Entra ID sign-in logs to distinguish malicious brute-force storms from stale cached employee passwords.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50053 smart lockout',
    mitreId: 'T1110',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'AADSTS50053 (IdsLocked) means Microsoft Entra ID Smart Lockout temporarily blocked a sign-in after repeated invalid password attempts from an unfamiliar IP or because the account appears locked on-premises. In DFIR triage, correlate preceding AADSTS50126 bursts, client IP diversity, and familiar-location exclusions to separate active credential-guessing attacks from stale mobile email clients.',
    intro: [
      'Microsoft Entra ID Smart Lockout tracks failed password attempts per user and distinguishes familiar client locations from unfamiliar ones so external attackers cannot trivially denial-of-service lock employees out of corporate offices. When an authentication attempt crosses the configured lockout threshold, or hits a locked hybrid Active Directory account during pass-through authentication, Entra emits status.errorCode 50053.',
      'In raw Sign-In JSON exports, AADSTS50053 is often misread as proof that an attack failed completely. While Smart Lockout stops password guessing temporarily, high-volume 50053 spikes reveal exactly which accounts adversaries are targeting and whether a prior password spray already slipped past the threshold using a valid credential.'
    ],
    deepDive: [
      'Crucially, Entra ID also returns 50053 even if the supplied password is correct while the account sits in the locked state, preventing attackers from using Smart Lockout as an oracle. Analysts must inspect the exact window immediately preceding the first 50053 event—as well as the hour following cooldown—for AADSTS50074, AADSTS50076, or errorCode 0 from the same subnet or autonomous system number.',
      'In hybrid tenants using Microsoft Entra Connect with Pass-through Authentication or Password Hash Synchronization, Smart Lockout thresholds should always be stricter than the on-premises AD lockout policy. Otherwise, external bots exhaust the AD threshold first, locking the employee out of internal domain resources while Entra continues logging 50053.'
    ],
    scenario: 'At 03:18 UTC, a finance analyst account (payroll.lead@contoso-demo.invalid) emits 14 AADSTS50126 failures followed by 9 AADSTS50053 blocks across three rotating external addresses (198.51.100.14, 198.51.100.41, and 203.0.113.88) using legacy ActiveSync clients. Loading the Entra Sign-In JSON into AuditVane triggers AV-002, AV-006, and AV-009 together; reviewing the timeline confirms zero errorCode 0 successes after lockout cleared, but the SOC rotates the password anyway after confirming a valid password probe hit AADSTS50074 six hours earlier.',
    fieldTable: [
      ['status.errorCode = 50053', 'Account locked by Smart Lockout or AD policy', 'Cluster of 50053 events across unfamiliar external IPs'],
      ['status.additionalDetails', 'Explains malicious IP lockout vs on-prem lock', 'Mentions repeated sign-in attempts with wrong password'],
      ['ipAddress / autonomousSystemNumber', 'Source network triggering lockout counter', 'Multiple hosting/VPN ASNs targeting a single UPN'],
      ['clientAppUsed', 'Protocol carrying failed password guesses', 'Legacy clients (IMAP4, SMTP, Other clients) drive spray loops'],
      ['riskLevelDuringSignIn', 'Identity Protection score at lockout time', 'Elevated risk paired with passwordSpray risk detection'],
      ['incomingTokenType = none', 'Direct credential submission without SSO token', 'Confirms interactive or legacy password auth attempt']
    ],
    comparisonTitle: 'Stale Employee Client vs. Malicious Brute-Force Smart Lockout',
    comparisonHeaders: ['Signal', 'Stale Cached Password (Benign)', 'Targeted Brute Force / Spray (Malicious)'],
    comparisonRows: [
      ['Source IP / ASN', 'Single home ISP or corporate egress NAT', 'Dozens of rotating proxy or VPS ASNs'],
      ['User-Agent / Client', 'Corporate Outlook Mobile or known macOS Mail', 'Custom scripts, python-requests, or legacy SMTP/IMAP'],
      ['Target Breadth', 'One user immediately after password reset', 'Repeated lockouts across execs, HR, and finance accounts'],
      ['Post-Cooldown Outcome', 'Single errorCode 0 after user updates saved password', 'Continued 50126, 50074, or 53003 probes post-unlock']
    ],
    jsonTitle: 'Entra ID AADSTS50053 Smart Lockout JSON Payload',
    jsonSample: '{\n  "id": "signin-50053-a01",\n  "createdDateTime": "2026-12-06T03:18:42Z",\n  "userPrincipalName": "payroll.lead@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "198.51.100.14",\n  "clientAppUsed": "Exchange ActiveSync",\n  "userAgent": "Android-Mail/2026.11",\n  "conditionalAccessStatus": "notApplied",\n  "riskLevelDuringSignIn": "medium",\n  "location": { "city": "Sample City", "countryOrRegion": "NL" },\n  "status": {\n    "errorCode": 50053,\n    "failureReason": "Sign-in was blocked because it came from an IP address with malicious activity",\n    "additionalDetails": "The account is locked, you have tried to sign in too many times with an incorrect user ID or password."\n  }\n}',
    jsonWalkthrough: [
      'Because conditionalAccessStatus reads notApplied on legacy protocols when Security Defaults or modern CA blocks are missing, the 50053 lockout was the only barrier halting credential guessing on payroll.lead@contoso-demo.invalid.',
      'Correlate this record timestamp against AuditLogs and preceding 50126/50074 rows before assuming the password remained unguessed.'
    ],
    commandTitle: 'KQL Hunt & Graph Export for AADSTS50053 Clusters',
    commandSample: '// Microsoft Sentinel KQL: correlate Smart Lockout with prior valid-password hits\nSigninLogs\n| where TimeGenerated > ago(7d) and ResultType in ("50053", "50126", "50074", "50076")\n| summarize Lockouts=countif(ResultType=="50053"), BadPwd=countif(ResultType=="50126"), ValidPwdMFA=countif(ResultType in ("50074","50076")), DistinctIPs=dcount(IPAddress) by UserPrincipalName\n| where Lockouts >= 3\n| order by ValidPwdMFA desc, Lockouts desc\n\n# PowerShell Microsoft Graph export for AuditVane\n$rows = Get-MgAuditLogSignIn -Filter "status/errorCode eq 50053" -Top 250\n@{ value = $rows } | ConvertTo-Json -Depth 10 | Out-File .\\Entra_50053.json -Encoding utf8',
    commandOutputTitle: 'Sample KQL Smart Lockout Correlation Output',
    commandOutputSample: 'UserPrincipalName                 Lockouts BadPwd ValidPwdMFA DistinctIPs\n-----------------                 -------- ------ ----------- -----------\npayroll.lead@contoso-demo.invalid 9        14     1           4\nops.user@contoso-demo.invalid     5        11     0           1',
    triageSteps: [
      'Load Entra Sign-In JSON exports into AuditVane and review AV-006 and AV-009 findings around the locked user principal name.',
      'Check the 24 hours preceding the first 50053 event for AADSTS50074, AADSTS50076, or errorCode 0 from any external IP.',
      'Verify whether the clientAppUsed field indicates legacy authentication (IMAP4, POP3, SMTP, ActiveSync) that bypasses standard MFA prompts.',
      'Confirm in hybrid AD whether the on-premises account status is locked due to Pass-through Authentication pass-through failures.',
      'Reset the password and revoke sessions if any valid-password indicator appeared; otherwise help the user purge stale saved credentials.'
    ],
    verificationChecklist: [
      'Confirmed zero unexpected errorCode 0 sign-ins occurred before or after the 50053 window.',
      'Verified legacy authentication protocols are blocked via Conditional Access.',
      'Confirmed Smart Lockout threshold is set lower than on-premises AD lockout limits.'
    ],
    pitfalls: [
      'Because Entra intentionally throws 50053 even for correct passwords during an active lockout window, a stream of 50053 records never proves the attacker lacks the true password.',
      'Smart Lockout does not distinguish between malicious spray attempts and forgotten credentials on legacy phones sharing a corporate NAT; always inspect User-Agent and ASN alongside raw failure counts.'
    ],
    faqs: [
      { q: 'Does AADSTS50053 confirm an attacker guessed the password?', a: 'No. It indicates repeated failed attempts triggered Smart Lockout or the hybrid AD account is already locked. Check adjacent 50074, 50076, and 0 events to verify password exposure.' },
      { q: 'Why does Smart Lockout still block a legitimate user from signing in?', a: 'If the user shares an IP address classified as unfamiliar or locked with failing devices, or if the account is locked in on-premises AD, Entra still enforces the 50053 block until cooldown expires.' },
      { q: 'How long does an Entra Smart Lockout window last?', a: 'By default, Entra locks the account for 1 minute initially and increases duration exponentially on repeated failures up to configured tenant thresholds.' }
    ],
    relatedSlugs: [
      'aadsts50126-invalid-credentials-spray-hunting',
      'password-spray-smart-lockout-entra-triage',
      'entra-id-sign-in-error-codes-50126-50074-50076-53003-cheat-sheet'
    ]
  },
  {
    slug: 'aadsts50055-expired-password-entra-sign-in',
    layoutVariant: 'reference',
    seoTitle: 'AADSTS50055 Expired Password Log Guide',
    title: 'AADSTS50055 Reference: Detecting Expired Password Sign-Ins in Entra ID Logs',
    description: 'Interpret AADSTS50055 expired password events in Entra ID logs to spot stale password reuse, dormant accounts, and compromised legacy credentials.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50055 expired password',
    mitreId: 'T1078',
    relatedRules: ['AV-006'],
    readTime: '6 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'AADSTS50055 (InvalidPasswordExpiredPassword) indicates the user submitted a syntactically matching cloud password that has passed its tenant expiration policy. From a forensics perspective, external AADSTS50055 events are critical because they confirm the caller possessed the account’s actual prior password, exposing breached credential dumps or dormant service accounts awaiting rotation.',
    intro: [
      'When a cloud-only Microsoft Entra ID account reaches its maximum password age without rotating, the next authentication using that credential returns status.errorCode 50055. Unlike AADSTS50126, which masks whether the user typed the right password, 50055 explicitly confirms the expired password matched the stored hash.',
      'For threat hunters, AADSTS50055 is a high-fidelity signal for credential-stuffing replays from older data breaches. Threat actors frequently spray years-old combo lists against corporate tenants, unknowingly validating correct expired passwords that defenders would miss if they ignored every non-zero ResultType.'
    ],
    deepDive: [
      'Note the architectural distinction between AADSTS50055 and AADSTS50144. Code 50055 applies to cloud-managed Entra ID passwords (including Password Hash Synchronization tenants when cloud expiry applies), whereas 50144 flags an expired password stored inside on-premises Active Directory during federated or Pass-through Authentication.',
      'Dormant contractor accounts, shared mailboxes left password-enabled, and break-glass accounts lacking FIDO2 enforcement routinely generate 50055 noise. However, a 50055 event originating from an anomalous hosting provider ASN warrants immediate investigation to see whether the caller successfully pivoted into the self-service password change prompt immediately afterward.'
    ],
    scenario: 'During a quarterly audit, an analyst reviews Entra logs for a dormant vendor mailbox (vendor.sync@contoso-demo.invalid) and spots three AADSTS50055 events from 203.0.113.55 using curl/8.6.0. AuditVane raises AV-003 and AV-006 simultaneously, proving an external script replayed a leaked historic password; checking Entra Directory Audits confirms the account was blocked from completing self-service reset because SSPR was disabled for guests and contractors.',
    fieldTable: [
      ['status.errorCode = 50055', 'Cloud password matched hash but expired', 'External IP hit confirms historic password exposure'],
      ['authenticationDetails[].succeeded', 'Step result for password verification', 'Shows password matched before expiry interrupt fired'],
      ['ipAddress / location', 'Geographic origin of expired-password attempt', 'Foreign VPS ASN indicates breach-list replay'],
      ['userAgent', 'Browser or programmatic client string', 'Automated scripts (curl, python-requests) indicate stuffing'],
      ['appDisplayName', 'Target service prompting credential check', 'My Sign-Ins or SSPR endpoints indicate hijack attempts'],
      ['riskLevelAggregated', 'Overall Identity Protection user risk', 'Correlates with leakedCredentials risk events']
    ],
    comparisonTitle: 'AADSTS50055 vs. Related Credential & Expiry Codes',
    comparisonHeaders: ['Error Code', 'Directory Authority', 'Forensic Implication for Analysts'],
    comparisonRows: [
      ['50055', 'Cloud-only Entra ID password policy', 'Supplied password MATCHED expired cloud hash'],
      ['50144', 'On-premises Active Directory (hybrid/PTA)', 'Supplied password MATCHED expired AD password'],
      ['50126', 'Invalid username or password', 'Submitted credential did NOT match current hash'],
      ['50133 / 50173', 'Revoked SSO artifact / refresh token', 'Existing token invalidated after expiry or reset']
    ],
    jsonTitle: 'Entra ID AADSTS50055 Expired Password JSON Record',
    jsonSample: '{\n  "id": "signin-50055-b02",\n  "createdDateTime": "2026-12-06T11:42:09Z",\n  "userPrincipalName": "vendor.sync@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "203.0.113.55",\n  "clientAppUsed": "Browser",\n  "userAgent": "curl/8.6.0",\n  "conditionalAccessStatus": "notApplied",\n  "riskLevelDuringSignIn": "high",\n  "status": {\n    "errorCode": 50055,\n    "failureReason": "The password is expired.",\n    "additionalDetails": "The user password has expired and must be changed before signing in."\n  }\n}',
    jsonWalkthrough: [
      'A curl/8.6.0 client cannot interactively complete a password-change prompt, yet receiving errorCode 50055 gives the automated script confirmation that the username exists and the breached password previously worked.'
    ],
    commandTitle: 'KQL Query for External Expired-Password Credential Replay',
    commandSample: '// Hunt AADSTS50055 events hitting from unusual apps or non-interactive scripts\nSigninLogs\n| where TimeGenerated > ago(30d) and ResultType == "50055"\n| project TimeGenerated, UserPrincipalName, IPAddress, UserAgent, AppDisplayName, RiskLevelDuringSignIn\n| join kind=leftouter (\n    AuditLogs | where OperationName has_any ("Change user password", "Reset user password")\n    | project ResetTime=TimeGenerated, Target=tostring(TargetResources[0].userPrincipalName), OperationName\n) on $left.UserPrincipalName == $right.Target\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Output Linking 50055 to Password Changes',
    commandOutputSample: 'TimeGenerated        UserPrincipalName                IPAddress      UserAgent   ResetTime\n-------------        -----------------                ---------      ---------   ---------\n2026-12-06T11:42:09Z vendor.sync@contoso-demo.invalid 203.0.113.55   curl/8.6.0  (null)',
    triageSteps: [
      'Filter Entra Sign-In logs in AuditVane for status.errorCode 50055 alongside AV-003 User-Agent anomalies.',
      'Check AuditLogs immediately afterward for Change user password or Reset user password events on the same UPN.',
      'Determine whether the password reuse indicates the user recycled a breached password across external SaaS sites.',
      'Reset the password to a random high-entropy secret or disable the account if it represents a retired contractor or service mailbox.'
    ],
    verificationChecklist: [
      'Verified no attacker completed an inline password change after receiving AADSTS50055.',
      'Disabled interactive sign-in for unused shared or vendor mailboxes.',
      'Reviewed Identity Protection leakedCredentials alerts for the targeted UPN.'
    ],
    pitfalls: [
      'Never dismiss AADSTS50055 as a harmless helpdesk expiry ticket when it originates outside known corporate or employee ISP networks.',
      'Remember that passwordless-enforced tenants still emit 50055 if legacy passwords remain populated and unrotated in the directory.'
    ],
    faqs: [
      { q: 'Does AADSTS50055 prove the attacker typed the right expired password?', a: 'Yes. Entra checks password validity before returning the expiry interrupt, so 50055 confirms the submitted string matched the expired password.' },
      { q: 'What is the difference between AADSTS50055 and AADSTS50144?', a: 'AADSTS50055 flags an expired cloud Entra ID password, whereas AADSTS50144 specifically reflects an expired on-premises Active Directory password.' },
      { q: 'Should I enforce frequent password rotation to stop 50055?', a: 'Modern NIST and Microsoft guidance favor banned-password protection and phishing-resistant MFA over forced periodic rotation, which encourages predictable password increments.' }
    ],
    relatedSlugs: [
      'aadsts50144-hybrid-ad-password-expired-logs',
      'aadsts50126-invalid-credentials-spray-hunting',
      'entra-id-sign-in-error-codes-50126-50074-50076-53003-cheat-sheet'
    ]
  },
  {
    slug: 'aadsts50056-invalid-null-password-entra-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'AADSTS50056 Null Password Entra Guide',
    title: 'AADSTS50056 Walkthrough: Tracing Invalid or Null Password Sign-Ins in Entra',
    description: 'Analyze AADSTS50056 null password errors in Entra ID sign-in logs to spot passwordless account probing, sync breaks, and federated misconfigurations.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50056 null password',
    mitreId: 'T1589',
    relatedRules: ['AV-006'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'AADSTS50056 (InvalidPasswordNoPasswordInUserRecord) occurs when a user submits a password to Microsoft Entra ID, but the directory record has no password hash stored. This legitimately affects passwordless-only, federated, or newly synced accounts awaiting Password Hash Synchronization—yet external bursts confirm attackers are actively enumerating cloud accounts that lack local passwords.',
    intro: [
      'Not every Microsoft Entra ID identity stores a password hash in the cloud. Organizations running Active Directory Federation Services (AD FS), third-party IdPs, Pass-through Authentication before sync completes, or pure cloud passwordless accounts intentionally omit the directory password attribute.',
      'When someone attempts a username-plus-password login (for instance via ROPC, legacy SMTP, or a browser form) against one of those records, Entra ID rejects the request with status.errorCode 50056. During incident response, tracking 50056 reveals both broken hybrid sync flows and reconnaissance probes checking which accounts accept direct cloud password authentication.'
    ],
    deepDive: [
      'An attacker scanning a newly acquired tenant domain often hits 50056 on federated employees who normally authenticate through Okta or AD FS. Seeing 50056 across dozens of usernames indicates the adversary is testing direct login.microsoftonline.com fallback or Resource Owner Password Credentials (ROPC) grants to bypass the external IdP.',
      'Conversely, if an administrator deliberately defederates a domain (for example moving off a third-party mail provider or retiring AD FS), widespread 50056 events immediately pinpoint every user whose cloud password hash has not yet synced via Microsoft Entra Connect.'
    ],
    scenario: 'At 16:04 UTC, 42 federated employee accounts in contoso-demo.invalid emit AADSTS50056 within four minutes from 192.0.2.91 targeting the Microsoft Graph PowerShell app ID via legacy client headers. Opening the exported JSON in AuditVane highlights AV-006 and AV-009 anomalies, showing an external bot attempting direct Entra password fallback rather than redirecting through the corporate SAML IdP.',
    fieldTable: [
      ['status.errorCode = 50056', 'No password hash exists in Entra directory', 'Spikes across federated users signal direct-login probing'],
      ['authenticationProtocol', 'OAuth2, ROPC, or WS-Trust auth flow', 'ROPC targeting passwordless users signals bypass attempt'],
      ['ipAddress / autonomousSystemNumber', 'Origin network sending password submission', 'External VPS probing multiple federated UPNs'],
      ['appId / appDisplayName', 'Client application requesting token', 'CLI or mail clients probing fallback authentication'],
      ['userType', 'Member vs Guest account classification', 'B2B guests naturally lack local passwords in resource tenant'],
      ['homeTenantId vs resourceTenantId', 'Cross-tenant boundary indicator', 'Verifies whether request hit resource tenant by mistake']
    ],
    comparisonTitle: 'Why Entra ID Returns AADSTS50056 Across Tenant Architectures',
    comparisonHeaders: ['Account Type', 'Expected Cause of 50056', 'SOC Triage Priority'],
    comparisonRows: [
      ['Federated Member (Okta / AD FS)', 'Caller bypassed IdP or attempted ROPC fallback', 'High if external IP sweeps many UPNs'],
      ['Passwordless Cloud User', 'FIDO2/Authenticator user attempted password field', 'Medium — confirms account exists without password'],
      ['Newly Synced Hybrid User', 'Entra Connect PHS initial sync not finished', 'Low — IT provisioning delay'],
      ['B2B Guest Account', 'Guest attempted local tenant password login', 'Low — direct guest to home tenant login']
    ],
    jsonTitle: 'Entra ID AADSTS50056 Null Password JSON Event',
    jsonSample: '{\n  "id": "signin-50056-c03",\n  "createdDateTime": "2026-12-07T16:04:12Z",\n  "userPrincipalName": "eng.director@contoso-demo.invalid",\n  "appDisplayName": "Microsoft Graph Command Line Tools",\n  "ipAddress": "192.0.2.91",\n  "clientAppUsed": "Mobile Apps and Desktop clients",\n  "authenticationProtocol": "ropc",\n  "conditionalAccessStatus": "notApplied",\n  "riskLevelDuringSignIn": "low",\n  "status": {\n    "errorCode": 50056,\n    "failureReason": "Invalid or null password: password doesn\'t exist in the directory for this user.",\n    "additionalDetails": "Passwordless or federated user attempted direct password verification."\n  }\n}',
    jsonWalkthrough: [
      'Notice authenticationProtocol is ropc and appDisplayName is Microsoft Graph Command Line Tools: the attacker deliberately probed whether eng.director@contoso-demo.invalid accepted cloud-local password auth without browser redirection.'
    ],
    commandTitle: 'KQL Query for Federated Bypass Probes Returning AADSTS50056',
    commandSample: '// Group AADSTS50056 sweeps by source IP and targeted UPN count\nSigninLogs\n| where TimeGenerated > ago(7d) and ResultType == "50056"\n| summarize TargetedUsers=dcount(UserPrincipalName), Attempts=count(), Apps=make_set(AppDisplayName, 5) by IPAddress, AuthenticationProtocol\n| where TargetedUsers >= 5\n| order by TargetedUsers desc',
    commandOutputTitle: 'Sample KQL Enumeration Sweep Output',
    commandOutputSample: 'IPAddress    AuthenticationProtocol TargetedUsers Attempts Apps\n---------    ---------------------- ------------- -------- ----\n192.0.2.91   ropc                   42            44       ["Microsoft Graph Command Line Tools"]',
    triageSteps: [
      'Export Sign-In logs and load into AuditVane to group 50056 errors by source IP and authenticationProtocol.',
      'Confirm whether the targeted users belong to a federated domain, passwordless rollout group, or failed PHS sync batch.',
      'Inspect Microsoft Entra Connect Health to rule out Password Hash Synchronization outages before escalating as an attack.',
      'Block ROPC and legacy authentication via Conditional Access so attackers cannot probe cloud-local passwords.'
    ],
    verificationChecklist: [
      'Verified no unexpected Password Hash Sync toggle or staging-mode drift occurred.',
      'Confirmed external IP sweeps hitting 50056 did not pivot to AADSTS50074 on cloud-only admin accounts.',
      'Documented cloud-only break-glass accounts separately from federated workforce users.'
    ],
    pitfalls: [
      'AADSTS50056 is an effective user-enumeration oracle when returned inconsistently compared to AADSTS50034; an attacker discovers both that the UPN exists and that it uses federation or passwordless auth.',
      'Avoid enabling emergency passwords on federated accounts purely to silence 50056 alerts during defederation testing.'
    ],
    faqs: [
      { q: 'Why does a valid employee see AADSTS50056 on a cloud app?', a: 'Either the app sent a password check directly to Entra while the user is federated, Entra Connect has not synced their hash yet, or the account is configured without a directory password.' },
      { q: 'Does AADSTS50056 mean an attacker succeeded?', a: 'No token is issued on 50056. It signals that Entra lacked a stored password hash to compare against, which commonly halts ROPC or password-spray attempts.' },
      { q: 'How do attackers use 50056 during reconnaissance?', a: 'Sweeping UPN lists against direct password endpoints reveals which accounts are cloud-managed versus federated or passwordless, helping attackers focus phishing kits.' }
    ],
    relatedSlugs: [
      'aadsts50034-user-not-found-enum-hunting',
      'ropc-resource-owner-password-grant-hunting',
      'entra-id-sign-in-error-codes-50126-50074-50076-53003-cheat-sheet'
    ]
  },
  {
    slug: 'aadsts50057-disabled-account-sign-in-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'AADSTS50057 Disabled Account Log Hunting',
    title: 'AADSTS50057 Hunting: Spotting Probes Against Disabled Entra ID Accounts',
    description: 'Hunt AADSTS50057 disabled user sign-in logs in Microsoft Entra ID to catch leaver credential reuse, lingering tokens, and stale spray lists.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50057 disabled account',
    mitreId: 'T1078',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'AADSTS50057 (UserDisabled) indicates the target Entra ID account exists but has accountEnabled set to false, blocking token issuance. In threat hunting, 50057 hits from external IPs expose password-spray wordlists containing former employees, lingering stolen refresh tokens after offboarding, or adversaries probing recently suspended accounts immediately following incident containment.',
    intro: [
      'Disabling a compromised or departed employee account (accountEnabled = false) cuts off new interactive logins, but it does not stop threat actors or stale clients from knocking on Microsoft Entra ID endpoints. Every subsequent attempt—whether password-based or token refresh—records status.errorCode 50057.',
      'Monitoring AADSTS50057 is uniquely valuable during post-breach containment validation. If an adversary captured a victim’s session cookie or persistent OAuth refresh token prior to disablement, repeated non-interactive 50057 failures pinpoints the exact attacker IP still holding stolen token material.'
    ],
    deepDive: [
      'Combine AADSTS50057 with isInteractive = false and incomingTokenType to differentiate two distinct stories. Interactive password failures on a long-departed employee indicate commodity password spraying using outdated OSINT scraped from public profiles. Non-interactive refreshToken attempts immediately after an IR team disables a mailbox prove an active adversary was still replaying stolen session artifacts.',
      'Note that Entra checks account status carefully across both cloud-only and hybrid accounts: disabling an account in on-premises AD syncs accountEnabled = false to Entra at the next delta cycle, triggering 50057 within minutes—unless a cloud-only account or lingering session slipped past Continuous Access Evaluation.'
    ],
    scenario: 'Two hours after IR disables a suspected BEC mailbox (ap.clerk@contoso-demo.invalid), non-interactive sign-in logs begin throwing AADSTS50057 every 15 minutes from 198.51.100.73 with incomingTokenType = refreshToken and userAgent = axios/1.7.2. AuditVane flags AV-003 and AV-006 on the export, confirming the threat actor still possessed a stolen AiTM refresh token and allowing defenders to pivot on 198.51.100.73 across the rest of the tenant.',
    fieldTable: [
      ['status.errorCode = 50057', 'Account exists but sign-in is disabled', 'Confirms block held; inspect for live attacker replay'],
      ['isInteractive = false', 'Non-interactive token refresh attempt', 'Strong sign of lingering stolen refresh token'],
      ['incomingTokenType', 'primaryRefreshToken, refreshToken, or none', 'Refresh tokens reveal post-disable AiTM replay'],
      ['originalTransferMethod', 'How original token was obtained', 'Spots deviceCodeFlow or FOCI token persistence'],
      ['ipAddress / ASN', 'Network attempting access to disabled UPN', 'New external IPs post-offboarding confirm breach list'],
      ['userAgent', 'Client or framework generating requests', 'axios/python-requests signals automated replay loop']
    ],
    comparisonTitle: 'Post-Disablement 50057 Telemetry Patterns',
    comparisonHeaders: ['Pattern', 'Benign Offboarding Noise', 'Active Threat Replay Indicator'],
    comparisonRows: [
      ['Token Type', 'Cached Outlook Mobile / Teams PRT on laptop', 'refreshToken from unmanaged Linux or VPS IP'],
      ['Source IP', 'Former employee’s home ISP / corporate Wi-Fi', 'Foreign hosting ASN unrelated to employee travel'],
      ['Timing', 'Immediately when laptop wakes from sleep', 'Continuous polling every 10–30 minutes after containment'],
      ['Adjacent Hits', 'No other accounts touched by same IP', 'Same IP probes multiple active coworkers with 50126/50074']
    ],
    jsonTitle: 'Entra ID AADSTS50057 Non-Interactive Replay Payload',
    jsonSample: '{\n  "id": "signin-50057-d04",\n  "createdDateTime": "2026-12-07T20:14:51Z",\n  "userPrincipalName": "ap.clerk@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "198.51.100.73",\n  "isInteractive": false,\n  "incomingTokenType": "refreshToken",\n  "userAgent": "axios/1.7.2",\n  "conditionalAccessStatus": "notApplied",\n  "riskLevelDuringSignIn": "high",\n  "status": {\n    "errorCode": 50057,\n    "failureReason": "The user account is disabled.",\n    "additionalDetails": "The user account is disabled in Microsoft Entra ID."\n  }\n}',
    jsonWalkthrough: [
      'Even though errorCode 50057 denied the token refresh, incomingTokenType = refreshToken and axios/1.7.2 pinpoint the exact attacker infrastructure trying to maintain persistence on the disabled account.'
    ],
    commandTitle: 'KQL Query to Pivot From Disabled Account 50057 Hits to Active Targets',
    commandSample: '// Find external IPs hammering disabled accounts that also hit active users\nlet DisabledIPs = SigninLogs\n| where TimeGenerated > ago(14d) and ResultType == "50057"\n| distinct IPAddress;\nunion SigninLogs, AADNonInteractiveUserSignInLogs\n| where TimeGenerated > ago(14d) and IPAddress in (DisabledIPs)\n| summarize Total=count(), DisabledHits=countif(ResultType=="50057"), Successes=countif(ResultType=="0"), Users=make_set(UserPrincipalName, 10) by IPAddress\n| order by Successes desc, DisabledHits desc',
    commandOutputTitle: 'Sample KQL Cross-Account Pivot Output',
    commandOutputSample: 'IPAddress      Total DisabledHits Successes Users\n---------      ----- ------------ --------- -----\n198.51.100.73  28    19           1         ["ap.clerk@contoso-demo.invalid","treasury@contoso-demo.invalid"]',
    triageSteps: [
      'Union interactive SigninLogs and AADNonInteractiveUserSignInLogs inside Sentinel or load both JSON exports into AuditVane.',
      'Isolate external IPs generating AADSTS50057 after account disablement or employee departure dates.',
      'Pivot on every flagged IP address across all active tenant accounts to identify secondary compromises.',
      'Revoke refresh tokens explicitly via Revoke-MgUserSignInSession before ever re-enabling a previously disabled account.'
    ],
    verificationChecklist: [
      'Confirmed Revoke-MgUserSignInSession executed alongside account disablement.',
      'Verified no active coworkers reported errorCode 0 from the same 50057 source IP.',
      'Confirmed former employee accounts remain disabled without active delegated inbox permissions.'
    ],
    pitfalls: [
      'Never re-enable a temporarily disabled account for HR review or eDiscovery without first resetting credentials and revoking all refresh tokens; otherwise previously stolen tokens may instantly resume working if still unexpired.',
      'Entra Sign-In logs differentiate interactive and non-interactive exports—skipping AADNonInteractiveUserSignInLogs hides silent refresh-token replays hitting 50057.'
    ],
    faqs: [
      { q: 'Does disabling a user in Entra ID immediately kill existing sessions?', a: 'Disablement triggers Continuous Access Evaluation revocation for CAE-capable apps like Exchange and Graph, while non-CAE tokens fail upon next refresh with AADSTS50057.' },
      { q: 'Why do I see AADSTS50057 months after an employee left?', a: 'Attackers routinely spray outdated employee directories scraped from public sources, generating 50057 noise—or an old phone still has a cached mailbox profile.' },
      { q: 'Should SOC teams alert on every AADSTS50057 event?', a: 'Alert selectively on high-signal pivots: non-interactive refreshToken retries from external ASNs, or 50057 IPs that also emit 50074/0 on active accounts.' }
    ],
    relatedSlugs: [
      'aadsts50173-revoked-token-post-password-reset',
      'interactive-vs-non-interactive-entra-sign-in-logs-in-investigations',
      'continuous-access-evaluation-cae-entra-logs'
    ]
  },
  {
    slug: 'aadsts50058-silent-signin-token-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'AADSTS50058 Silent Sign-In Log Guide',
    title: 'AADSTS50058 Forensics: Analyzing Silent Sign-In Failures in Entra ID Logs',
    description: 'Investigate AADSTS50058 silent sign-in interrupts in Entra ID logs to separate benign SSO cookie drops from headless script and browser-theft attempts.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50058 silent sign-in',
    mitreId: 'T1539',
    relatedRules: ['AV-003', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'AADSTS50058 (UserInformationNotProvided) indicates an application attempted a silent sign-in (such as prompt=none) without a valid session cookie or usable user context, requiring interactive authentication. In DFIR, AADSTS50058 commonly reflects expired browser SSO cookies—yet surges from headless browsers or foreign proxies indicate automated cookie-validation or session-theft checks failing.',
    intro: [
      'Modern web and Single-Page Applications (SPAs) routinely send background OAuth authorize requests carrying prompt=none to verify whether a user still holds a live Entra ID SSO session without interrupting them with a login screen. If the browser holds no usable ESTSAUTH cookie or multiple ambiguous sessions, Entra responds with status.errorCode 50058.',
      'Because 50058 produces no dramatic "Access Denied" warning to employees, SOC teams frequently drop it from ingestion filters. Yet during cookie-replay incidents, AADSTS50058 reveals the exact moment an attacker’s stolen cookie jar expired, failed origin checks, or got replayed in a mismatched browser profile.'
    ],
    deepDive: [
      'Under normal conditions, Office.com, Teams web, and SharePoint trigger occasional 50058 events right after a laptop restarts, cookies clear, or Incognito windows open—immediately followed within seconds by a normal interactive login (errorCode 0) from the exact same corporate IP and User-Agent.',
      'Malicious 50058 clusters look markedly different: an unknown VPS IP submits silent token checks across multiple apps (Exchange, OneDrive, My Sign-Ins) using HeadlessChrome, Playwright, or scripted HTTP wrappers without a subsequent interactive login from that user—testing whether an exfiltrated browser cookie remains accepted.'
    ],
    scenario: 'At 09:52 UTC, a marketing manager’s account (brand.mgr@contoso-demo.invalid) emits six AADSTS50058 events within 90 seconds from 203.0.113.19 running HeadlessChrome/131.0 targeting Outlook Web and SharePoint. Importing the JSON into AuditVane surfaces AV-003 and AV-009 anomalies; checking adjacent logs shows the attacker tried replaying cookies harvested by an infostealer three days earlier after the user’s token had already been revoked.',
    fieldTable: [
      ['status.errorCode = 50058', 'Silent auth requested without active session context', 'No follow-up interactive login from same IP suggests probing'],
      ['userAgent', 'Browser engine sending prompt=none check', 'HeadlessChrome or automation tooling flags cookie replay'],
      ['appDisplayName', 'Resource testing silent SSO status', 'Rapid sweep across OWA, SharePoint, and My Sign-Ins'],
      ['ipAddress / ASN', 'Network executing silent session check', 'Hosting ASN mismatched against victim’s daily egress'],
      ['isInteractive = true', 'Front-channel authorize endpoint hit', 'Appears in interactive SigninLogs despite silent param'],
      ['correlationId', 'Groups silent check with fallback prompt', 'Orphaned correlationId with no 0 event signals failure']
    ],
    comparisonTitle: 'Normal SSO Expiry vs. Infostealer Cookie Replay Check',
    comparisonHeaders: ['Attribute', 'Normal Browser SSO Drop', 'Stolen Cookie Validation Failure'],
    comparisonRows: [
      ['Follow-Up Event', 'Interactive errorCode 0 within 10–30 seconds', 'Abrupt stop or repeated failures from foreign IP'],
      ['User-Agent', 'Standard managed Edge/Chrome/Safari version', 'HeadlessChrome, stale browser build, or script UA'],
      ['Device Details', 'deviceId populated, isCompliant = true', 'Blank deviceId, unmanaged Linux/Windows VM'],
      ['User Context', 'Single app tab reloading after sleep', 'Rapid automated checks against 3+ M365 portals']
    ],
    jsonTitle: 'Entra ID AADSTS50058 Silent Sign-In Failure JSON',
    jsonSample: '{\n  "id": "signin-50058-e05",\n  "createdDateTime": "2026-12-08T09:52:14Z",\n  "userPrincipalName": "brand.mgr@contoso-demo.invalid",\n  "appDisplayName": "Office 365 SharePoint Online",\n  "ipAddress": "203.0.113.19",\n  "clientAppUsed": "Browser",\n  "userAgent": "Mozilla/5.0 X11; Linux x86_64 HeadlessChrome/131.0",\n  "conditionalAccessStatus": "notApplied",\n  "riskLevelDuringSignIn": "medium",\n  "status": {\n    "errorCode": 50058,\n    "failureReason": "A silent sign-in request was sent but no user is signed in.",\n    "additionalDetails": "The cookies used to represent the user session were not sent in the request."\n  }\n}',
    jsonWalkthrough: [
      'The HeadlessChrome/131.0 userAgent paired with missing session cookies from 203.0.113.19 shows an automated replay attempt failing Entra’s silent SSO check—no corporate Linux VM matched this marketing user.'
    ],
    commandTitle: 'KQL Query for Anomalous AADSTS50058 Headless Replay Checks',
    commandSample: '// Spot silent sign-in failures from unmanaged browsers lacking follow-up SSO success\nSigninLogs\n| where TimeGenerated > ago(7d) and ResultType == "50058"\n| where UserAgent has_any ("Headless", "python", "axios", "curl", "Playwright") or isempty(DeviceDetail.deviceId)\n| summarize Failures=count(), Apps=make_set(AppDisplayName, 6) by UserPrincipalName, IPAddress, UserAgent\n| where Failures >= 3\n| order by Failures desc',
    commandOutputTitle: 'Sample KQL Silent-Auth Anomaly Output',
    commandOutputSample: 'UserPrincipalName              IPAddress     UserAgent                                  Failures Apps\n-----------------              ---------     ---------                                  -------- ----\nbrand.mgr@contoso-demo.invalid 203.0.113.19  Mozilla/5.0 X11; Linux x86_64 Headless... 6        ["Office 365 SharePoint Online","Outlook"]',
    triageSteps: [
      'Import Entra Sign-In JSON exports into AuditVane and filter for 50058 combined with AV-003 headless browser strings.',
      'Check whether the user endpoint ran any unexpected browser extensions or suffered recent infostealer detections in EDR.',
      'Review prior 7 days for any errorCode 0 from the same external IP before concluding the stolen cookie was dead on arrival.',
      'Run Revoke-MgUserSignInSession and rotate credentials if EDR confirms local browser cookie theft.'
    ],
    verificationChecklist: [
      'Verified no prior errorCode 0 sign-ins originated from the 50058 IP.',
      'Endpoint checked for malware or infostealer cookie access.',
      'Confirmed Conditional Access Token Protection or compliant device requirements evaluated cleanly.'
    ],
    pitfalls: [
      'AADSTS50058 generates very high volume in normal browser fleets using Incognito mode or strict third-party cookie blocking; filter by deviceId presence, User-Agent, and ASN before alerting.',
      'Note that silent checks with no user context sometimes omit userPrincipalName entirely until matched by correlationId or IP.'
    ],
    faqs: [
      { q: 'Is AADSTS50058 always malicious?', a: 'No. It routinely fires whenever an SPA sends prompt=none and the browser has cleared or expired its Entra SSO cookies.' },
      { q: 'Can AADSTS50058 expose an infostealer infection?', a: 'Yes. If an infostealer exports stale cookies and a buyer replays them in a headless browser, Entra logs 50058 alongside anomalous IPs and User-Agents.' },
      { q: 'How do I fix repeated legitimate AADSTS50058 errors?', a: 'Applications should catch login_required / 50058 responses and fall back to an interactive sign-in request instead of looping silent frames.' }
    ],
    relatedSlugs: [
      'estsauthpersistent-cookie-theft-entra-logs',
      'spotting-suspicious-user-agents-python-axios-curl-in-entra-logs',
      'primary-refresh-token-prt-and-session-cookie-replay-indicators'
    ]
  },
  {
    slug: 'aadsts50072-mfa-enrollment-required-entra-logs',
    layoutVariant: 'reference',
    seoTitle: 'AADSTS50072 MFA Enrollment Log Guide',
    title: 'AADSTS50072 Reference: MFA Enrollment Required Interrupts in Entra ID Logs',
    description: 'Decode AADSTS50072 MFA enrollment interrupts in Entra ID logs to catch exposed passwords on unenrolled accounts before attackers register their own MFA.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50072 MFA enrollment',
    mitreId: 'T1098',
    relatedRules: ['AV-004', 'AV-006'],
    readTime: '7 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'AADSTS50072 (UserStrongAuthEnrollmentRequiredInterrupt) means the user passed first-factor password verification, has no Multi-Factor Authentication enrolled yet, and must interactively register MFA before accessing the requested resource. From a security standpoint, any external AADSTS50072 event signals an urgent race condition: whoever supplied that valid password can potentially enroll their own MFA device.',
    intro: [
      'Newly provisioned hires, acquired subsidiary accounts, and dormant service users often sit temporarily without MFA methods registered. When an application requests a token for an unenrolled identity during a flow that requires interactive strong-authentication enrollment, Microsoft Entra ID halts authentication with status.errorCode 50072.',
      'Unlike AADSTS50079—which specifically arises during security-info registration policy enforcement—AADSTS50072 reflects an immediate strong-authentication interrupt demanding interactive MFA enrollment. Critically, reaching either code confirms the caller supplied the right password.'
    ],
    deepDive: [
      'Attackers running credential stuffing or abusing leaked onboarding spreadsheets actively prize accounts returning 50072. If Security Info registration is open to all IP addresses without Temporary Access Pass (TAP) gating or trusted-location Conditional Access, an external intruder simply opens a browser, signs in with the valid password, enrolls their own Authenticator app, and achieves full persistent takeover.',
      'In AuditVane workflows, pairing AADSTS50072 in Sign-In JSON with AuditLogs entries for User registered security info exposes full onboarding hijack chains inside a single timeline.'
    ],
    scenario: 'One morning after HR batch-imports 18 seasonal contractors, account temp.07@contoso-demo.invalid triggers AADSTS50072 from 198.51.100.120 targeting Outlook on the Web. Two minutes later, AuditLogs records User registered security info from the same foreign address. Dropping both files into AuditVane illuminates AV-004 and AV-006, giving IR immediate justification to wipe the rogue authenticator method and enforce TAP-only MFA onboarding.',
    fieldTable: [
      ['status.errorCode = 50072', 'Password valid; interactive MFA enrollment required', 'Urgent risk of attacker claiming MFA ownership'],
      ['authenticationRequirement', 'multiFactorAuthentication required', 'Confirms resource or CA policy demanded MFA'],
      ['ipAddress / location', 'Origin reaching enrollment gate', 'External ASN during onboarding = high hijack risk'],
      ['appDisplayName', 'Resource interrupted prior to token grant', 'My Sign-Ins follow-up confirms onboarding started'],
      ['deviceDetail.isManaged', 'Whether device is Intune/Entra managed', 'Unmanaged browser + 50072 = critical alert'],
      ['conditionalAccessStatus', 'Evaluated policy outcome', 'Shows gap if Register Security Info CA is missing']
    ],
    comparisonTitle: 'Comparing Entra MFA Enrollment & Challenge Error Codes',
    comparisonHeaders: ['Error Code', 'User MFA Enrollment State', 'Password Status & Risk'],
    comparisonRows: [
      ['50072', 'No MFA method enrolled (interactive prompt)', 'PASSWORD VALID — immediate onboarding hijack risk'],
      ['50079', 'Must register security info (CA/policy gate)', 'PASSWORD VALID — registration campaign or hijack'],
      ['50074', 'MFA already enrolled, challenge required', 'PASSWORD VALID — attacker stalled at second factor'],
      ['50076', 'MFA required due to risk or location CA', 'PASSWORD VALID — step-up challenge triggered']
    ],
    jsonTitle: 'Entra ID AADSTS50072 Interactive Enrollment Interrupt JSON',
    jsonSample: '{\n  "id": "signin-50072-f06",\n  "createdDateTime": "2026-12-08T13:11:04Z",\n  "userPrincipalName": "temp.07@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "198.51.100.120",\n  "clientAppUsed": "Browser",\n  "conditionalAccessStatus": "failure",\n  "riskLevelDuringSignIn": "high",\n  "authenticationRequirement": "multiFactorAuthentication",\n  "status": {\n    "errorCode": 50072,\n    "failureReason": "User needs to perform multi-factor authentication. There could be multiple things requiring multi-factor, e.g. Conditional Access policies, per-user enforcement, requested by client, among others.",\n    "additionalDetails": "The user must enroll in multi-factor authentication interactively."\n  }\n}',
    jsonWalkthrough: [
      'Notice the high riskLevelDuringSignIn and authenticationRequirement = multiFactorAuthentication: reaching 50072 confirms the attacker held a working temporary password for temp.07@contoso-demo.invalid.'
    ],
    commandTitle: 'KQL Hunt Linking AADSTS50072 to Rogue MFA Registrations',
    commandSample: '// Detect external 50072 hits followed by security info registration\nSigninLogs\n| where TimeGenerated > ago(7d) and ResultType == "50072"\n| join kind=leftouter (\n    AuditLogs | where OperationName has "User registered security info"\n    | project RegTime=TimeGenerated, Target=tostring(TargetResources[0].userPrincipalName), RegDetails=tostring(ResultDescription)\n) on $left.UserPrincipalName == $right.Target\n| where isnull(RegTime) or RegTime between (TimeGenerated .. (TimeGenerated + 30m))\n| project TimeGenerated, UserPrincipalName, IPAddress, RiskLevelDuringSignIn, RegTime, RegDetails',
    commandOutputTitle: 'Sample KQL Enrollment Hijack Correlation',
    commandOutputSample: 'TimeGenerated        UserPrincipalName             IPAddress       RiskLevel RegTime              RegDetails\n-------------        -----------------             ---------       --------- -------              ----------\n2026-12-08T13:11:04Z temp.07@contoso-demo.invalid  198.51.100.120  high      2026-12-08T13:13:02Z User registered Authenticator app',
    triageSteps: [
      'Correlate Entra Sign-In JSON and Entra AuditLogs JSON inside AuditVane to spot AV-006 + AV-004 pairs.',
      'Immediately verify whether the user registered security info from the same external IP after 50072 fired.',
      'Reset the password, revoke sessions, and delete unverified authentication methods via Microsoft Graph.',
      'Require Temporary Access Pass (TAP) or trusted-location Conditional Access for the Register Security Info user action.'
    ],
    verificationChecklist: [
      'Removed any attacker-enrolled Authenticator, phone, or FIDO2 method.',
      'Reset temporary onboarding password and revoked all refresh tokens.',
      'Scoped Conditional Access to restrict MFA registration to managed networks or TAP.'
    ],
    pitfalls: [
      'Because 50072 shares a generic failureReason message similar to 50074 in some legacy API views, always inspect status.errorCode numerically rather than string-matching failureReason alone.',
      'Single-admin tenants hitting 50072 during non-interactive PowerShell calls can lock out script automation unless handled via certificate-based app auth or interactive onboarding.'
    ],
    faqs: [
      { q: 'Does AADSTS50072 mean the account password was compromised?', a: 'If the event comes from an unfamiliar external IP or ASN, yes—Entra only triggers 50072 after the primary password check succeeds.' },
      { q: 'How can defenders stop attackers from hijacking 50072 prompts?', a: 'Use Conditional Access targeting the Register Security Info user action so enrollment requires a compliant device, trusted corporate location, or IT-issued Temporary Access Pass.' },
      { q: 'Why does 50072 also appear during non-interactive flows?', a: 'Background apps and CLI tools lacking interactive browser support cannot render the MFA enrollment wizard, stalling on 50072 until the user registers interactively.' }
    ],
    relatedSlugs: [
      'aadsts50079-security-info-registration-gate',
      'investigating-unauthorized-mfa-registration-security-info-changes',
      'temporary-access-pass-tap-abuse-forensics'
    ]
  },
  {
    slug: 'aadsts50074-strong-auth-mfa-required-triage',
    layoutVariant: 'walkthrough',
    seoTitle: 'AADSTS50074 Strong Auth MFA Triage Guide',
    title: 'AADSTS50074 Walkthrough: Triaging Valid-Password MFA Prompts in Entra ID Logs',
    description: 'Master AADSTS50074 triage in Entra ID sign-in logs to catch compromised employee passwords stopped at MFA before push fatigue or AiTM attacks succeed.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50074 strong authentication',
    mitreId: 'T1078',
    relatedRules: ['AV-006', 'AV-003'],
    readTime: '7 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'AADSTS50074 (UserStrongAuthClientAuthNRequired) indicates strong authentication (MFA) is required to finish signing in. Crucially, Microsoft Entra ID validates the username and password before issuing AADSTS50074—meaning any 50074 originating from an attacker IP, proxy ASN, or scripted User-Agent confirms the employee’s password is already compromised even though no token was granted.',
    intro: [
      'Across SOC queues worldwide, AADSTS50074 is the single most commonly misclassified Entra ID error code. Tier-1 analysts glancing at dashboards see "Failure" and "Strong Authentication is required," assume MFA saved the day, and close the ticket without resetting the password.',
      'In reality, reaching 50074 proves the first factor passed. If the employee did not initiate that login, the adversary already holds a working password and is simply one step away from launching MFA push-bombing, waiting for the user to approve a stray prompt, or relaying the login through an AiTM reverse proxy.'
    ],
    deepDive: [
      'Because employees legitimately emit AADSTS50074 every time a session expires and Entra asks for an Authenticator tap, analysts must enrich 50074 with three discriminators: source ASN and geolocation compared to the user’s 30-day baseline, User-Agent automation markers (axios, python-requests, Edge/18), and whether the identical correlationId transitions to errorCode 0 seconds later.',
      'Tracking isolated 50074 hits right after a wide AADSTS50126 password spray is one of the highest-return blue-team hunts possible: out of 5,000 failed spray lines, the lone 50074 exposes the exact employee whose weak password matched.'
    ],
    scenario: 'At 22:17 UTC, a treasury analyst (cash.mgmt@contoso-demo.invalid) records one AADSTS50074 from 203.0.113.104 running python-requests/2.32.3, preceded by 400 AADSTS50126 hits across the company from the same /24. AuditVane raises AV-003 and AV-006 immediately. Zero errorCode 0 events followed, proving MFA held—but the SOC resets cash.mgmt’s password that night to cut off future MFA fatigue or cross-SaaS credential stuffing.',
    fieldTable: [
      ['status.errorCode = 50074', 'Strong Authentication (MFA) required', 'Valid password proved when source IP is untrusted'],
      ['authenticationDetails[]', 'Step-by-step factor validation array', 'Shows Password succeeded prior to MFA interrupt'],
      ['ipAddress / autonomousSystemNumber', 'Origin network presenting valid password', 'Hosting/proxy ASN confirms external compromise'],
      ['userAgent', 'Client HTTP library or browser string', 'Scripted UA exposes automated spray verification'],
      ['correlationId', 'Links initial 50074 to follow-up 0 or 500121', 'Shows if MFA was passed, denied, or abandoned'],
      ['conditionalAccessStatus', 'CA verdict (often failure during interrupt)', 'Re-check matching errorCode 0 for final CA outcome']
    ],
    comparisonTitle: 'Legitimate Employee 50074 vs. Compromised-Password 50074',
    comparisonHeaders: ['Dimension', 'Normal Daily MFA Step', 'External Password Compromise'],
    comparisonRows: [
      ['Origin IP / Country', 'Matches employee home ISP or office NAT', 'Unfamiliar hosting VPS, Tor, or foreign proxy ASN'],
      ['User-Agent', 'Same Edge/Chrome/Mobile browser as prior 30d', 'python-requests, axios, curl, or mismatch OS'],
      ['Completion Sequence', 'errorCode 0 in 5–45 seconds on same correlationId', 'Abandoned timeout, 500121 denial, or repeated retries'],
      ['Preceding Context', 'Normal start of business day or app launch', 'Follows AADSTS50126 password spray across coworkers']
    ],
    jsonTitle: 'Entra ID AADSTS50074 Valid-Password Interrupt JSON',
    jsonSample: '{\n  "id": "signin-50074-g07",\n  "createdDateTime": "2026-12-09T22:17:38Z",\n  "userPrincipalName": "cash.mgmt@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "203.0.113.104",\n  "clientAppUsed": "Browser",\n  "userAgent": "python-requests/2.32.3",\n  "conditionalAccessStatus": "failure",\n  "riskLevelDuringSignIn": "high",\n  "authenticationDetails": [\n    { "authenticationMethod": "Password", "succeeded": true, "authenticationStepResultDetail": "Correct password" },\n    { "authenticationMethod": "Mobile app notification", "succeeded": false, "authenticationStepResultDetail": "MFA required" }\n  ],\n  "status": {\n    "errorCode": 50074,\n    "failureReason": "Strong Authentication is required."\n  }\n}',
    jsonWalkthrough: [
      'The authenticationDetails array removes all guesswork: Password shows succeeded: true ("Correct password") while the mobile app push halted at MFA required.'
    ],
    commandTitle: 'KQL Hunt Separating Compromised 50074 Hits From Daily Employee Noise',
    commandSample: '// Find 50074 events whose IP never produced a benign compliant login in prior 30d\nlet KnownIPs = SigninLogs | where TimeGenerated between (ago(30d) .. ago(1d)) and ResultType == "0" and DeviceDetail.isCompliant == true | distinct IPAddress;\nSigninLogs\n| where TimeGenerated > ago(24h) and ResultType == "50074" and IPAddress !in (KnownIPs)\n| project TimeGenerated, UserPrincipalName, IPAddress, UserAgent, RiskLevelDuringSignIn, CorrelationId\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Compromised Password Hit',
    commandOutputSample: 'TimeGenerated        UserPrincipalName               IPAddress      UserAgent              RiskLevel CorrelationId\n-------------        -----------------               ---------      ---------              --------- -------------\n2026-12-09T22:17:38Z cash.mgmt@contoso-demo.invalid  203.0.113.104  python-requests/2.32.3 high      9d2f4e10-0000-4a1b-8c00-500740000001',
    triageSteps: [
      'Load Entra Sign-In JSON into AuditVane and review AV-006 alongside AV-003 User-Agent detections.',
      'Expand authenticationDetails inside the Event Inspector to verify Password succeeded before 50074 fired.',
      'Search the same correlationId and UserPrincipalName over the next 15 minutes for errorCode 0 or 500121 MFA denials.',
      'Force a password reset and check whether the user reused that password on unmanaged third-party SaaS apps.'
    ],
    verificationChecklist: [
      'Password rotated for every external high-risk 50074 target even without errorCode 0.',
      'Confirmed zero subsequent successful logins from the 50074 IP address.',
      'Validated user did not receive unauthorized MFA prompts via phone interview or 500121 logs.'
    ],
    pitfalls: [
      'Never automate account lockouts purely on single AADSTS50074 counts—normal hybrid workers routinely emit multiple 50074 records per day as sessions refresh.',
      'Remember that passwordless users cannot trigger a valid-password 50074; seeing 50074 on an account you believed was passwordless reveals password fallback remains enabled.'
    ],
    faqs: [
      { q: 'Does AADSTS50074 mean MFA was bypassed?', a: 'No. MFA stopped token issuance at that exact step—however, reaching 50074 proves the supplied password was valid and requires immediate rotation if from an untrusted IP.' },
      { q: 'Why does authenticationDetails sometimes omit Password details?', a: 'Certain non-interactive token flows or cached browser flows present an existing session cookie rather than re-checking a password string.' },
      { q: 'What follow-up code indicates the user rejected a push after 50074?', a: 'Look for AADSTS500121 sharing the same correlationId or timestamp window, which confirms an MFA challenge was denied or timed out.' }
    ],
    relatedSlugs: [
      'aadsts50076-mfa-challenge-risk-policy-triage',
      'aadsts500121-mfa-failed-declined-fatigue-logs',
      'entra-id-sign-in-error-codes-50126-50074-50076-53003-cheat-sheet'
    ]
  },
  {
    slug: 'aadsts50076-mfa-challenge-risk-policy-triage',
    layoutVariant: 'hunting',
    seoTitle: 'AADSTS50076 Risk Policy MFA Triage Guide',
    title: 'AADSTS50076 Hunting: Decoding Location & Risk-Driven MFA Step-Ups in Entra',
    description: 'Hunt AADSTS50076 Conditional Access MFA step-up events in Entra ID logs to spot stolen credentials triggering impossible travel or policy challenges.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50076 MFA challenge',
    mitreId: 'T1078',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'AADSTS50076 (UserStrongAuthClientAuthNRequiredInterrupt) signals that a Conditional Access policy, Identity Protection risk rule, or location shift explicitly demanded MFA step-up before issuing a token. In DFIR hunting, external AADSTS50076 events prove either a valid password or reusable single-factor session cookie crossed a trust boundary—demanding immediate password reset and session revocation.',
    intro: [
      'While AADSTS50074 represents a general strong-authentication requirement, AADSTS50076 specifically fires when something changed in the session risk or context: a login jumped to a new country, crossed out of a trusted corporate named location, targeted a sensitive app, or triggered an Identity Protection sign-in risk threshold.',
      'For defenders, AADSTS50076 is an early-warning alarm bell. Even when Conditional Access successfully pauses the login to demand MFA, the very fact that an external adversary triggered 50076 confirms they already satisfied the preceding authentication factor.'
    ],
    deepDive: [
      'Always examine appliedConditionalAccessPolicies inside raw Sign-In JSON whenever 50076 appears. That array names the exact policy—for example "Require MFA for Risky Sign-ins" or "Require MFA from Unmanaged Locations"—explaining precisely why Entra elevated the challenge.',
      'AiTM reverse-proxy kits routinely emit AADSTS50076 first when the proxy server in another country relays the victim’s password, followed 15 to 60 seconds later by errorCode 0 once the victim completes the relayed MFA prompt. Hunting 50076-to-0 transitions across distant ASNs catches AiTM compromises before post-exploitation begins.'
    ],
    scenario: 'At 15:08 UTC, a legal counsel account (legal.vp@contoso-demo.invalid) emits AADSTS50076 from 198.51.100.202 while the victim’s managed laptop actively operates from 192.0.2.44 in the home office. Checking appliedConditionalAccessPolicies shows "Require MFA Outside Named Locations" enforced the challenge, yet 38 seconds later errorCode 0 issued from 198.51.100.202. AuditVane links both events under AV-006 and AV-009, exposing a live AiTM reverse-proxy takeover.',
    fieldTable: [
      ['status.errorCode = 50076', 'Policy, risk, or location demanded MFA step-up', 'External IP proves prior password or cookie passed'],
      ['appliedConditionalAccessPolicies[]', 'Exact CA policy enforcing MFA prompt', 'Reveals whether risk or geo policy fired'],
      ['riskEventTypes_v2[]', 'Identity Protection triggers attached', 'anonymizedIPAddress or unfamiliarFeatures'],
      ['ipAddress / location', 'Country and ASN crossing location boundary', 'Concurrent foreign IP vs office IP = AiTM'],
      ['deviceDetail.isCompliant', 'Managed endpoint verification state', 'False + foreign IP raises escalation priority'],
      ['correlationId', 'Links 50076 prompt to subsequent outcome', '50076 -> 0 across proxy IP confirms MFA passed']
    ],
    comparisonTitle: 'AADSTS50076 Risk Transitions During Incident Triage',
    comparisonHeaders: ['Sequence', 'Probable Explanation', 'Immediate Responder Action'],
    comparisonRows: [
      ['50076 -> 0 (same user home/VPN IP)', 'Employee switched network or roaming ISP', 'Verify VPN transition; low risk'],
      ['50076 -> abandoned (foreign VPS IP)', 'Attacker held valid password, stopped by MFA', 'Reset password; audit other SaaS reuse'],
      ['50076 -> 0 (foreign VPS IP)', 'AiTM proxy or MFA push fatigue succeeded', 'Critical IR: revoke sessions, reset pwd, wipe MFA'],
      ['50076 -> 53003 (second CA hit)', 'Subsequent policy blocked device/location', 'Reset password & inspect token persistence']
    ],
    jsonTitle: 'Entra ID AADSTS50076 Policy Step-Up JSON Payload',
    jsonSample: '{\n  "id": "signin-50076-h08",\n  "createdDateTime": "2026-12-09T15:08:22Z",\n  "userPrincipalName": "legal.vp@contoso-demo.invalid",\n  "appDisplayName": "Microsoft Office 365 Portal",\n  "ipAddress": "198.51.100.202",\n  "conditionalAccessStatus": "failure",\n  "riskLevelDuringSignIn": "medium",\n  "appliedConditionalAccessPolicies": [\n    { "displayName": "CA-Require-MFA-Outside-Corporate", "result": "failure", "enforcedGrantControls": ["Mfa"] }\n  ],\n  "status": {\n    "errorCode": 50076,\n    "failureReason": "Due to a configuration change made by your administrator, or because you moved to a new location, you must use multi-factor authentication to access the resource."\n  }\n}',
    jsonWalkthrough: [
      'The failureReason text notes location or administrator change, while appliedConditionalAccessPolicies identifies CA-Require-MFA-Outside-Corporate—making it clear 198.51.100.202 triggered an external-location MFA challenge.'
    ],
    commandTitle: 'KQL Hunt for Rapid 50076-to-0 AiTM Proxy Transitions',
    commandSample: '// Spot AADSTS50076 followed by errorCode 0 from the same external IP within 5 minutes\nlet Challenges = SigninLogs | where TimeGenerated > ago(7d) and ResultType == "50076" | project ChallengeTime=TimeGenerated, UserPrincipalName, IPAddress, CorrelationId, RiskLevelDuringSignIn;\nlet Successes = SigninLogs | where TimeGenerated > ago(7d) and ResultType == "0" | project SuccessTime=TimeGenerated, UserPrincipalName, IPAddress, CorrelationId, AppDisplayName;\nChallenges | join kind=inner Successes on UserPrincipalName, IPAddress\n| where SuccessTime between (ChallengeTime .. (ChallengeTime + 5m))\n| where RiskLevelDuringSignIn in ("medium", "high")\n| project ChallengeTime, SuccessTime, UserPrincipalName, IPAddress, RiskLevelDuringSignIn, AppDisplayName',
    commandOutputTitle: 'Sample KQL 50076-to-0 Detection Output',
    commandOutputSample: 'ChallengeTime        SuccessTime          UserPrincipalName             IPAddress       RiskLevel AppDisplayName\n-------------        -----------          -----------------             ---------       --------- --------------\n2026-12-09T15:08:22Z 2026-12-09T15:09:00Z legal.vp@contoso-demo.invalid 198.51.100.202  medium    Microsoft Office 365 Portal',
    triageSteps: [
      'Import Entra Sign-In JSON into AuditVane and correlate AV-006 events with AV-009 multi-country IP hopping.',
      'Check appliedConditionalAccessPolicies and riskEventTypes_v2 to confirm why MFA step-up triggered.',
      'Verify whether errorCode 0 occurred from the same external IP within 5 minutes, indicating MFA approval on a proxy or push fatigue.',
      'If confirmed malicious, execute Revoke-MgUserSignInSession, reset the password, and audit My Sign-Ins / Exchange rules.'
    ],
    verificationChecklist: [
      'Checked matching CorrelationId and IPAddress pairs for 50076 -> 0 completion.',
      'Verified no unauthorized inbox rules (AV-001) or MFA changes (AV-004) occurred after success.',
      'Assessed whether phishing-resistant Authentication Strength can replace push MFA.'
    ],
    pitfalls: [
      'Corporate VPN splits and mobile carrier roaming legitimately trigger 50076 every day—correlate with deviceDetail.isCompliant and autonomousSystemNumber before declaring compromise.',
      'Remember that Conditional Access policies in Report-Only mode log under conditionalAccessStatus differently and do not emit enforcing 50076 interrupts.'
    ],
    faqs: [
      { q: 'What separates AADSTS50076 from AADSTS50074?', a: 'AADSTS50074 is a general MFA requirement, whereas AADSTS50076 reflects a context shift—such as moving to a new IP/location, risk detection, or newly enabled CA MFA policy.' },
      { q: 'If 50076 is followed by errorCode 0, is it definitely AiTM?', a: 'Not automatically; traveling users complete 50076 -> 0 normally. Compare ASN, device compliance, User-Agent, and concurrent activity in the home office.' },
      { q: 'Does 50076 happen when Identity Protection detects medium risk?', a: 'Yes—a sign-in risk CA policy requiring MFA emits 50076 when Entra elevates the session challenge due to Identity Protection risk.' }
    ],
    relatedSlugs: [
      'aadsts50074-strong-auth-mfa-required-triage',
      'impossible-travel-vs-vpn-false-positives-asn-and-ip-triage-in-entra',
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs'
    ]
  },
  {
    slug: 'aadsts50078-mfa-expired-reauth-entra-logs',
    layoutVariant: 'playbook',
    seoTitle: 'AADSTS50078 Expired MFA Re-Auth Guide',
    title: 'AADSTS50078 Forensics: Auditing Expired MFA Claims in Entra ID Sign-In Logs',
    description: 'Diagnose AADSTS50078 expired MFA claim errors in Entra ID sign-in logs to spot stale stolen session cookies and policy-driven re-authentication walls.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50078 MFA expired',
    mitreId: 'T1550',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'AADSTS50078 (UserStrongAuthExpired) means the user previously satisfied Multi-Factor Authentication, but that MFA claim expired based on tenant policy or administrator configuration—forcing fresh MFA re-authentication. In DFIR investigations, unexpected external AADSTS50078 events pinpoint stale stolen session cookies or stolen PRT artifacts colliding with strict MFA re-auth lifetimes.',
    intro: [
      'Multi-Factor Authentication claims inside Microsoft Entra ID sessions do not live forever. Depending on Conditional Access sign-in frequency, MFA remembered-device settings, or legacy per-user MFA timers, an existing session eventually crosses its strong-authentication age limit and emits status.errorCode 50078.',
      'During incident response, AADSTS50078 tells defenders something distinct from 50074: the caller presented an older session artifact that had already passed MFA once in the past, and only now tripped an expiry check.'
    ],
    deepDive: [
      'When attackers exfiltrate ESTSAUTHPERSISTENT cookies via AiTM or endpoint infostealers and wait weeks before accessing a mailbox, their first automated replay often crashes into AADSTS50078. Analyzing that event reveals both the exact elapsed window since initial theft and the dormant attacker infrastructure waking back up.',
      'Combine AADSTS50078 with originalTransferMethod, incomingTokenType, and deviceDetail to separate a remote employee returning from vacation from an external replay bot probing a stolen token.'
    ],
    scenario: 'Twelve days after a phishing simulation missed a real AiTM lure, an executive assistant account (ea.exec@contoso-demo.invalid) emits AADSTS50078 from 192.0.2.155 during a non-interactive Exchange Web Services call while the employee sits at HQ (203.0.113.10). Loading both sign-in files into AuditVane lights up AV-006 and AV-009, exposing a dormant attacker token that expired right before reuse.',
    fieldTable: [
      ['status.errorCode = 50078', 'Previous MFA claim expired per tenant policy', 'External IP reveals aged stolen cookie replay'],
      ['incomingTokenType', 'primaryRefreshToken, refreshToken, or saml', 'Shows what historic artifact carried expired MFA'],
      ['isInteractive', 'True on browser redirect; false on refresh', 'Non-interactive spikes point to background clients/bots'],
      ['ipAddress / location', 'Origin presenting expired MFA token', 'Unfamiliar ASN confirms unauthorized replay'],
      ['deviceDetail.isCompliant', 'Endpoint compliance status', 'Unmanaged host + expired MFA token = alert'],
      ['sessionId', 'Correlates back to original MFA issuance', 'Trace sessionId backwards to find patient-zero login']
    ],
    comparisonTitle: 'Comparing Expired MFA & Token-Age Entra Error Codes',
    comparisonHeaders: ['Error Code', 'What Expired', 'Typical Forensic Context'],
    comparisonRows: [
      ['50078', 'Previous MFA claim expired', 'Aged cookie or remembered-MFA window elapsed'],
      ['70043', 'Refresh token failed CA sign-in frequency', 'CA Sign-In Frequency revoked silent refresh'],
      ['70044', 'Session expired due to CA max age', 'Interactive session exceeded CA session lifetime'],
      ['700082', 'Refresh token expired from inactivity', '90-day inactive OAuth token replay attempt']
    ],
    jsonTitle: 'Entra ID AADSTS50078 Expired MFA Claim JSON Event',
    jsonSample: '{\n  "id": "signin-50078-i09",\n  "createdDateTime": "2026-12-10T06:33:15Z",\n  "userPrincipalName": "ea.exec@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "192.0.2.155",\n  "isInteractive": false,\n  "incomingTokenType": "refreshToken",\n  "sessionId": "aa11bb22-0000-4000-8000-500780000009",\n  "conditionalAccessStatus": "failure",\n  "riskLevelDuringSignIn": "medium",\n  "status": {\n    "errorCode": 50078,\n    "failureReason": "Presented multi-factor authentication has expired due to policies configured by your administrator, you must refresh your multi-factor authentication to access the resource."\n  }\n}',
    jsonWalkthrough: [
      'Take the sessionId value (aa11bb22-0000-4000-8000-500780000009) and search backwards across 30 days of Sign-In JSON in AuditVane to locate the original AiTM or infostealer sign-in that minted the token.'
    ],
    commandTitle: 'KQL Query Tracing AADSTS50078 Back to Original Session Issuance',
    commandSample: '// Trace expired-MFA 50078 events back to original sessionId creation\nlet Expired = union SigninLogs, AADNonInteractiveUserSignInLogs\n| where TimeGenerated > ago(7d) and ResultType == "50078"\n| project ExpTime=TimeGenerated, UserPrincipalName, ExpIP=IPAddress, SessionId;\nSigninLogs | where TimeGenerated > ago(30d) and ResultType == "0"\n| join kind=inner Expired on SessionId, UserPrincipalName\n| where IPAddress != ExpIP\n| project OrigTime=TimeGenerated, OrigIP=IPAddress, ExpTime, ExpIP, UserPrincipalName, SessionId',
    commandOutputTitle: 'Sample KQL Cross-IP Session Reuse Output',
    commandOutputSample: 'OrigTime             OrigIP         ExpTime              ExpIP          UserPrincipalName            SessionId\n--------             ------         -------              -----          -----------------            ---------\n2026-11-28T14:20:01Z 203.0.113.10   2026-12-10T06:33:15Z 192.0.2.155    ea.exec@contoso-demo.invalid aa11bb22-0000-4000-8000-500780000009',
    triageSteps: [
      'Load both interactive and non-interactive Sign-In JSON exports into AuditVane.',
      'Filter for AADSTS50078 and inspect incomingTokenType and ipAddress against baseline corporate egress.',
      'Pivot on the sessionId value across historical logs to identify whether the session originally began on a corporate device or a proxy IP.',
      'Revoke sessions via Revoke-MgUserSignInSession and check Purview UAL for mailbox activity during the token’s live window.'
    ],
    verificationChecklist: [
      'Reviewed historical activity under the matching sessionId before expiry occurred.',
      'Confirmed no active Exchange inbox rules (AV-001) or OAuth consents (AV-005) remain.',
      'Evaluated shortening CA sign-in frequency for high-risk roles without disrupting UX.'
    ],
    pitfalls: [
      'Remember that attackers who triggered 50078 had a valid token previously—do not ignore the alert just because the token happened to expire today; audit what happened during the days it was alive.',
      'Shortening remember-MFA timers aggressively drives prompt fatigue, pushing users toward blindly approving rogue MFA pushes.'
    ],
    faqs: [
      { q: 'Does AADSTS50078 prove a password was leaked?', a: 'Not necessarily—50078 reflects an expired MFA claim inside an existing session or cookie, often linked to session theft or legitimate aging rather than a fresh password attempt.' },
      { q: 'Why does sessionId correlation matter on 50078?', a: 'If the same sessionId started on an employee’s Austin IP and later threw 50078 from a foreign VPS IP, it proves session cookie replay across networks.' },
      { q: 'How do I remediate legitimate users stuck looping on 50078?', a: 'Have the user complete an interactive browser sign-in with fresh MFA or clear stale desktop app caches inside Office/Teams.' }
    ],
    relatedSlugs: [
      'aadsts70043-sign-in-frequency-ca-token-logs',
      'aadsts70044-session-max-age-expired-entra',
      'primary-refresh-token-prt-and-session-cookie-replay-indicators'
    ]
  },
  {
    slug: 'aadsts50079-security-info-registration-gate',
    layoutVariant: 'reference',
    seoTitle: 'AADSTS50079 Security Info Gate Guide',
    title: 'AADSTS50079 Reference: Security Info Registration Prompts in Entra ID Logs',
    description: 'Decode AADSTS50079 security info registration prompts in Entra ID logs to stop attackers from enrolling rogue MFA devices on unenrolled accounts.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50079 security info',
    mitreId: 'T1098',
    relatedRules: ['AV-004', 'AV-006'],
    readTime: '7 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'AADSTS50079 (UserStrongAuthEnrollmentRequired) indicates a user authenticated successfully with their password, but tenant policy or a registration campaign requires them to enroll multi-factor authentication security info before signing in. Any external AADSTS50079 hit is critical: an attacker holding the valid password could register their own phone or Authenticator app immediately.',
    intro: [
      'During MFA rollouts, registration campaigns, or onboarding of new accounts, Microsoft Entra ID gates sign-ins using status.errorCode 50079. The user proves who they are with their password, and Entra halts access to redirect them to the My Sign-Ins security-info enrollment wizard.',
      'From a defender’s perspective, AADSTS50079 carries sharper urgency than 50074. When an attacker hits 50074, an existing employee phone stops them. When an attacker hits 50079, nobody owns the second factor yet—making the victim account ripe for silent full takeover if security-info registration is unrestricted.'
    ],
    deepDive: [
      'Threat actors actively scan freshly leaked credentials or newly hired employee email patterns hoping to catch accounts stuck at 50079. Once registered, the attacker receives legitimate MFA challenges going forward, effectively locking out the real employee unless IT manually removes the rogue device.',
      'Pairing Entra Sign-In JSON (50079) with Directory Audit JSON (User registered security info) reveals whether the registration gate stopped an attacker or accidentally handed them persistent MFA enrollment.'
    ],
    scenario: 'Following a weekend migration, a warehouse supervisor account (dock.sup@contoso-demo.invalid) emits AADSTS50079 from 198.51.100.188 targeting Microsoft 365 Web. Ninety seconds later, Directory Audits logs Admin or User registered security info adding an SMS phone number. AuditVane flags AV-004 and AV-006 on the unified timeline, prompting immediate account reset, phone deletion, and Conditional Access registration protection.',
    fieldTable: [
      ['status.errorCode = 50079', 'User must register MFA security info', 'Valid password + NO existing MFA barrier'],
      ['authenticationDetails[]', 'Confirms primary password verification passed', 'Password succeeded before registration redirect'],
      ['appDisplayName', 'Target portal triggering onboarding gate', 'Followed rapidly by My Sign-Ins access'],
      ['ipAddress / ASN', 'Network reaching registration wizard', 'External VPS ASN indicates active hijack'],
      ['riskLevelDuringSignIn', 'Identity Protection score at prompt', 'Medium/High risk requires instant lockout/reset'],
      ['deviceDetail.isManaged', 'Managed corporate device flag', 'Unmanaged device hitting 50079 warrants CA block']
    ],
    comparisonTitle: 'Security Info Registration Gate Risk Matrix (AADSTS50079)',
    comparisonHeaders: ['Scenario', 'Follow-Up Audit Event', 'Severity & Response'],
    comparisonRows: [
      ['New hire on corporate Wi-Fi', 'User registered security info from office IP', 'Normal onboarding — verify ticket'],
      ['External VPS IP hits 50079, abandons', 'No AuditLogs registration event', 'High — valid password leaked; reset immediately'],
      ['External VPS IP hits 50079, registers', 'User registered security info (phone/app)', 'Critical — full account takeover; reset + purge MFA'],
      ['Service account hits 50079', 'Repeated non-interactive failures', 'Medium — exclude/convert to workload identity']
    ],
    jsonTitle: 'Entra ID AADSTS50079 Security Info Registration JSON',
    jsonSample: '{\n  "id": "signin-50079-j10",\n  "createdDateTime": "2026-12-10T18:02:47Z",\n  "userPrincipalName": "dock.sup@contoso-demo.invalid",\n  "appDisplayName": "Microsoft Office 365 Portal",\n  "ipAddress": "198.51.100.188",\n  "clientAppUsed": "Browser",\n  "conditionalAccessStatus": "failure",\n  "riskLevelDuringSignIn": "high",\n  "status": {\n    "errorCode": 50079,\n    "failureReason": "User needs to perform multi-factor authentication. The user has not registered strong authentication methods.",\n    "additionalDetails": "User is required to enroll in security info before accessing this resource."\n  }\n}',
    jsonWalkthrough: [
      'A high-risk browser login reaching 50079 from 198.51.100.188 demands instant cross-checking against Directory AuditLogs for any phone or Authenticator enrollment within the next 10 minutes.'
    ],
    commandTitle: 'KQL Alert Rule for High-Risk AADSTS50079 Hijack Attempts',
    commandSample: '// Alert on external/risky 50079 hits across tenant\nSigninLogs\n| where TimeGenerated > ago(24h) and ResultType == "50079"\n| where RiskLevelDuringSignIn in ("medium", "high") or DeviceDetail.isCompliant == false\n| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, RiskLevelDuringSignIn, LocationDetails\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL High-Risk 50079 Queue',
    commandOutputSample: 'TimeGenerated        UserPrincipalName             IPAddress       AppDisplayName              RiskLevel\n-------------        -----------------             ---------       --------------              ---------\n2026-12-10T18:02:47Z dock.sup@contoso-demo.invalid 198.51.100.188  Microsoft Office 365 Portal high',
    triageSteps: [
      'Merge Entra Sign-In JSON and Entra Directory Audit JSON in AuditVane to surface AV-004 and AV-006 links.',
      'Check Get-MgUserAuthenticationMethod for the affected account to spot unknown SMS numbers or apps.',
      'Reset the user password immediately—even if registration was abandoned—because 50079 proved password validity.',
      'Deploy a Conditional Access policy restricting the Register Security Info user action to trusted corporate IPs or Temporary Access Pass sessions.'
    ],
    verificationChecklist: [
      'Deleted all unauthorized MFA methods and rotated account password.',
      'Revoked active sessions and inspected Exchange inbox rules (AV-001).',
      'Enabled Conditional Access protection for Register Security Info.'
    ],
    pitfalls: [
      'Do not rely on Security Defaults alone for new hires who keep default onboarding passwords; enforce unique TAPs instead of static temporary passwords emailed to personal addresses.',
      'Some reporting dashboards label both 50072 and 50079 as generic MFA enrollment required—always inspect the raw numeric errorCode.'
    ],
    faqs: [
      { q: 'Why is AADSTS50079 more dangerous than AADSTS50074?', a: 'At 50074, an existing MFA method blocks the attacker. At 50079, no MFA method exists yet—if registration is unrestricted, the attacker can claim MFA ownership.' },
      { q: 'How do Temporary Access Passes eliminate 50079 hijack risk?', a: 'Requiring a time-bound, IT-issued Temporary Access Pass for initial MFA registration blocks external adversaries who only hold leaked passwords.' },
      { q: 'Does AuditVane flag 50079 registration chains?', a: 'Yes, combining Entra Sign-Ins and Directory Audits inside AuditVane correlates AV-006 sign-in anomalies with AV-004 security-info changes chronologically.' }
    ],
    relatedSlugs: [
      'aadsts50072-mfa-enrollment-required-entra-logs',
      'investigating-unauthorized-mfa-registration-security-info-changes',
      'temporary-access-pass-tap-abuse-forensics'
    ]
  },
  {
    slug: 'aadsts50089-flow-token-expired-entra-forensics',
    layoutVariant: 'walkthrough',
    seoTitle: 'AADSTS50089 Flow Token Expired Guide',
    title: 'AADSTS50089 Walkthrough: Investigating Expired Flow Tokens in Entra ID Logs',
    description: 'Analyze AADSTS50089 flow token expiry events in Entra ID sign-in logs to distinguish slow MFA approvals from stalled AiTM proxy relays.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50089 flow token expired',
    mitreId: 'T1557',
    relatedRules: ['AV-006', 'AV-003'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'AADSTS50089 (FlowTokenExpired) indicates a short-lived authentication flow token—used internally during multi-step browser logins, password changes, or MFA handoffs—expired or was already consumed before submission. Benign users hit 50089 after leaving login tabs open too long; in DFIR, bursts indicate broken AiTM reverse-proxy relays or scripted replay races failing mid-handshake.',
    intro: [
      'Multi-step authentication in Microsoft Entra ID carries encrypted state forward across password entry, MFA challenges, Keep Me Signed In prompts, and federation redirects via short-lived flow tokens. When a user waits past the validity window, clicks the browser Back button, or double-submits a form, Entra aborts that step with status.errorCode 50089.',
      'Normally dismissed as harmless browser UX noise, AADSTS50089 becomes revealing when paired with anomalous User-Agents or foreign IPs. Reverse-proxy phishing frameworks juggle session state between the victim’s browser and login.microsoftonline.com—and when proxies lag, retry, or race against Microsoft updates, they emit clusters of 50089.'
    ],
    deepDive: [
      'Trace the full correlationId or userPrincipalName timeline whenever 50089 arrives from an external hosting IP. Attackers running slow headless relays or manual Evilginx/Tycoon debugging frequently trigger 50089 during the handoff from password submission to MFA prompt, then restart the flow immediately inside the same minute.',
      'Comparing userAgent consistency across the 50089 attempt and the immediately following errorCode 0 exposes whether a victim legitimately refreshed their browser tab or a proxy swapped client headers mid-authentication.'
    ],
    scenario: 'At 11:05 UTC, an operations director (ops.dir@contoso-demo.invalid) emits three AADSTS50089 errors within 90 seconds from 203.0.113.140 running axios/1.7.7 while attempting to finalize a My Sign-Ins login. Loading the JSON into AuditVane illuminates AV-003 and AV-006, revealing a stalled AiTM relay retrying the flow token until a fresh reverse-proxy session succeeded at 11:07 UTC.',
    fieldTable: [
      ['status.errorCode = 50089', 'Short-lived auth flow token expired/replayed', 'Clusters from proxy ASNs expose relay retries'],
      ['userAgent', 'Client submitting stale flow token', 'HTTP libraries (axios, node-fetch) indicate kit activity'],
      ['correlationId', 'Groups broken handshake retries', 'Repeated 50089 across distinct UAs flags AiTM'],
      ['appDisplayName', 'Portal mid-handshake at failure', 'My Sign-Ins or OWA with automated UA = urgent'],
      ['ipAddress / ASN', 'Network submitting expired flow state', 'Hosting VPS or residential proxy mismatch'],
      ['createdDateTime delta', 'Seconds between retry attempts', 'Sub-second double-submits reflect scripted automation']
    ],
    comparisonTitle: 'Benign Tab Timeout vs. AiTM Proxy Handshake Failure (AADSTS50089)',
    comparisonHeaders: ['Indicator', 'Idle Browser Tab Timeout', 'AiTM Relay / Script Race'],
    comparisonRows: [
      ['User-Agent', 'Consistent managed Edge/Chrome/Safari', 'Programmatic library or abrupt OS/browser flip'],
      ['Timing Pattern', 'Single failure after minutes/hours idle', '3+ rapid retries within 1–2 minutes'],
      ['IP Consistency', 'Matches user’s established corporate/home IP', 'Foreign VPS or proxy node unseen in 30 days'],
      ['Outcome', 'User refreshes tab and completes 0 normally', 'Follow-up 0 hits My Sign-Ins or spawns MFA change']
    ],
    jsonTitle: 'Entra ID AADSTS50089 Flow Token Expired JSON Payload',
    jsonSample: '{\n  "id": "signin-50089-k11",\n  "createdDateTime": "2026-12-11T11:05:19Z",\n  "userPrincipalName": "ops.dir@contoso-demo.invalid",\n  "appDisplayName": "My Sign-Ins",\n  "ipAddress": "203.0.113.140",\n  "clientAppUsed": "Browser",\n  "userAgent": "axios/1.7.7",\n  "conditionalAccessStatus": "notApplied",\n  "riskLevelDuringSignIn": "medium",\n  "status": {\n    "errorCode": 50089,\n    "failureReason": "Authentication failed due to flow token expired. Expected - auth codes, refresh tokens, and sessions expire over time or are revoked by the user or an admin.",\n    "additionalDetails": "The user needs to authenticate again to restart the flow."\n  }\n}',
    jsonWalkthrough: [
      'A human leaving a login tab open overnight never sends axios/1.7.7 from a foreign IP to My Sign-Ins—this payload captures an AiTM phishing backend stumbling over expired handshake state.'
    ],
    commandTitle: 'KQL Query for Rapid AADSTS50089 Retry Clusters',
    commandSample: '// Catch repeated 50089 flow-token errors from non-standard clients or foreign IPs\nSigninLogs\n| where TimeGenerated > ago(7d) and ResultType == "50089"\n| summarize Hits=count(), DistinctUAs=dcount(UserAgent), UAs=make_set(UserAgent, 4) by UserPrincipalName, IPAddress, bin(TimeGenerated, 10m)\n| where Hits >= 3 or DistinctUAs >= 2\n| order by Hits desc',
    commandOutputTitle: 'Sample KQL Flow-Token Retry Output',
    commandOutputSample: 'TimeGenerated        UserPrincipalName             IPAddress       Hits DistinctUAs UAs\n-------------        -----------------             ---------       ---- ----------- ---\n2026-12-11T11:00:00Z ops.dir@contoso-demo.invalid  203.0.113.140   3    2           ["axios/1.7.7","Mozilla/5.0 ..."]',
    triageSteps: [
      'Drop Entra Sign-In JSON into AuditVane and correlate 50089 records against AV-003 User-Agent hits.',
      'Check if the exact IP produced an errorCode 0 login within the following 10 minutes.',
      'Verify whether any User-Agent shift occurred across password submission and token issuance.',
      'If a foreign proxy succeeded afterward, revoke sessions immediately, reset credentials, and inspect Directory Audits.'
    ],
    verificationChecklist: [
      'Confirmed no follow-up errorCode 0 occurred from the anomalous 50089 IP.',
      'Checked Directory Audits for security-info changes or OAuth consents post-window.',
      'Documented legitimate SAML/SSO app retry loops separately to cut alert noise.'
    ],
    pitfalls: [
      'A high percentage of corporate 50089 logs come from employees bookmarking login.microsoftonline.com redirect URLs or pressing Back after MFA; always anchor hunts on IP anomaly, User-Agent, or retry velocity.',
      'Some mobile WebViews fail flow tokens when switching cellular towers mid-prompt, so check ASN ownership before escalating.'
    ],
    faqs: [
      { q: 'What is a flow token in Microsoft Entra ID?', a: 'It is a short-lived server-issued state token tying together sequential login steps such as password entry, MFA prompts, and Conditional Access checks.' },
      { q: 'Can AiTM phishing kits trigger AADSTS50089?', a: 'Yes. Relay latency, CAPTCHA delays, or session re-submissions inside reverse-proxy toolkits routinely expire or double-submit flow tokens.' },
      { q: 'Does AADSTS50089 mean credentials were valid?', a: 'Not always by itself—it only signals an expired or invalid handshake token. Inspect preceding authenticationDetails steps to confirm whether password validation occurred.' }
    ],
    relatedSlugs: [
      'aadsts50140-kmsi-interrupt-aitm-analysis',
      'aadsts50199-cmsi-interrupt-aitm-correlation',
      'spotting-suspicious-user-agents-python-axios-curl-in-entra-logs'
    ]
  },
  {
    slug: 'aadsts50097-device-auth-required-entra-logs',
    layoutVariant: 'hunting',
    seoTitle: 'AADSTS50097 Device Auth Log Hunting Guide',
    title: 'AADSTS50097 Hunting: Detecting Unmanaged Device Access Attempts in Entra ID',
    description: 'Hunt AADSTS50097 device authentication required logs in Entra ID to spot valid credentials or stolen tokens replayed from unmanaged attacker devices.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50097 device authentication',
    mitreId: 'T1550',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'AADSTS50097 (DeviceAuthenticationRequired) indicates a Conditional Access policy demanded cryptographic device authentication—such as an Entra Joined, Hybrid Joined, or Intune-compliant device—that the requesting client did not supply. In threat hunting, AADSTS50097 is a high-value canary exposing valid stolen credentials or AiTM session cookies being replayed from an attacker’s unmanaged workstation.',
    intro: [
      'Enforcing device compliance or Hybrid Entra Join inside Conditional Access is one of the strongest defenses against token theft and AiTM phishing. Even if a threat actor captures a victim’s password and MFA cookie, an attacker-controlled Linux VM or browser cannot present the corporate device certificate stored inside the employee’s TPM.',
      'When that gap stops an intruder mid-session, Entra ID records status.errorCode 50097. For SOC analysts, every unexpected 50097 on an employee who normally works exclusively on a managed laptop signals potential credential or cookie compromise waiting on the wrong side of the device gate.'
    ],
    deepDive: [
      'Unlike AADSTS53000 (which fires when a known device checks in as non-compliant) or AADSTS53001 (domain join missing), AADSTS50097 means no valid device authentication artifact was presented at all—often because the caller used an Incognito browser, unsupported Linux desktop, or raw token-replay script lacking a Primary Refresh Token (PRT).',
      'Watch closely for users who suddenly generate 50097 from a foreign hosting IP alongside deviceDetail.deviceId = empty while simultaneously succeeding normally on their corporate Windows device.'
    ],
    scenario: 'At 14:27 UTC, a systems engineer account (sys.eng@contoso-demo.invalid) emits AADSTS50097 from 192.0.2.210 running Chrome on Linux with no deviceId, even though the engineer’s managed Windows laptop (isCompliant = true) stayed online at 198.51.100.12 all afternoon. AuditVane raises AV-006 and AV-009, proving Conditional Access blocked a stolen credential replay—and prompting immediate password reset and PRT audit.',
    fieldTable: [
      ['status.errorCode = 50097', 'Missing cryptographic device authentication', 'Unmanaged attacker VM blocked by device CA policy'],
      ['deviceDetail.deviceId', 'Entra ID device GUID if presented', 'Empty/null GUID confirms zero device claim sent'],
      ['deviceDetail.operatingSystem', 'OS parsed from User-Agent', 'Sudden Linux/Android shift vs Windows corporate fleet'],
      ['deviceDetail.isCompliant', 'Intune compliance verdict', 'False/null contrasts with employee baseline'],
      ['ipAddress / ASN', 'Network lacking device certificate', 'External hosting/VPN ASN confirms replay'],
      ['appDisplayName', 'Protected corporate resource targeted', 'OWA, SharePoint, or Azure Portal targeted by actor']
    ],
    comparisonTitle: 'Device-Enforcement Conditional Access Error Codes Compared',
    comparisonHeaders: ['Error Code', 'Device Artifact State', 'Forensic Interpretation'],
    comparisonRows: [
      ['50097', 'No device authentication provided', 'Browser/script/unjoined host lacked TPM/PRT claim'],
      ['53000', 'Device known, marked non-compliant', 'Expired Intune check-in, OS patch gap, or jailbreak'],
      ['53001', 'Device not Hybrid Entra Joined', 'Unjoined machine hit AD-join requirement'],
      ['53002', 'App protection policy missing', 'Unapproved mobile client blocked by Intune MAM']
    ],
    jsonTitle: 'Entra ID AADSTS50097 Device Authentication Required JSON',
    jsonSample: '{\n  "id": "signin-50097-l12",\n  "createdDateTime": "2026-12-11T14:27:05Z",\n  "userPrincipalName": "sys.eng@contoso-demo.invalid",\n  "appDisplayName": "Azure Portal",\n  "ipAddress": "192.0.2.210",\n  "clientAppUsed": "Browser",\n  "deviceDetail": { "deviceId": "", "operatingSystem": "Linux", "browser": "Chrome 131.0", "isCompliant": false, "isManaged": false },\n  "conditionalAccessStatus": "failure",\n  "riskLevelDuringSignIn": "medium",\n  "status": {\n    "errorCode": 50097,\n    "failureReason": "Device authentication is required.",\n    "additionalDetails": "The resource requires device authentication which was not satisfied by the client."\n  }\n}',
    jsonWalkthrough: [
      'Empty deviceId alongside Linux + Chrome 131.0 against Azure Portal shows an unmanaged host passed earlier auth checks only to hit the device-authentication wall.'
    ],
    commandTitle: 'KQL Hunt for External Unmanaged Replays Blocked by AADSTS50097',
    commandSample: '// Spot users hitting 50097 from foreign/unmanaged hosts while also active on compliant devices\nlet CompliantUsers = SigninLogs | where TimeGenerated > ago(7d) and DeviceDetail.isCompliant == true | summarize CompOS=make_set(tostring(DeviceDetail.operatingSystem)) by UserPrincipalName;\nSigninLogs\n| where TimeGenerated > ago(7d) and ResultType == "50097" and isempty(DeviceDetail.deviceId)\n| join kind=inner CompliantUsers on UserPrincipalName\n| project TimeGenerated, UserPrincipalName, IPAddress, OS=DeviceDetail.operatingSystem, CompOS, AppDisplayName\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Device-Mismatch Hit Output',
    commandOutputSample: 'TimeGenerated        UserPrincipalName             IPAddress     OS     CompOS           AppDisplayName\n-------------        -----------------             ---------     --     ------           --------------\n2026-12-11T14:27:05Z sys.eng@contoso-demo.invalid  192.0.2.210   Linux  ["Windows10"]    Azure Portal',
    triageSteps: [
      'Import Entra Sign-In JSON into AuditVane and review AV-006 alongside device OS mismatches.',
      'Confirm with the employee whether they attempted access from a personal phone, browser profile, or unsupported browser (like Firefox without SSO extension).',
      'Check prior authenticationDetails steps to confirm if a valid password or MFA cookie was supplied before 50097 triggered.',
      'Reset credentials and revoke refresh tokens if the IP, ASN, or OS does not match the user’s known devices.'
    ],
    verificationChecklist: [
      'Verified no alternative cloud apps exempted from device CA accepted the same attacker IP.',
      'Confirmed user password reset and session revocation if IP was unrecognized.',
      'Audited Windows Sign-In/Edge browser SSO extension health for false positives.'
    ],
    pitfalls: [
      'Firefox on Windows/macOS and Chrome without the Microsoft Single Sign-On extension frequently omit device PRTs and trigger benign AADSTS50097 hits—confirm browser metadata before panicking.',
      'Remember that device-compliance CA blocks protect only the apps in scope; check if the same attacker IP succeeded against an excluded legacy app or portal.'
    ],
    faqs: [
      { q: 'Does AADSTS50097 stop AiTM reverse-proxy phishing?', a: 'Yes, when enforced on all target apps, an AiTM proxy server lacks the corporate device identity and fails at 50097 even after capturing MFA cookies.' },
      { q: 'How does AADSTS50097 differ from AADSTS53000?', a: 'AADSTS50097 means no device auth proof was presented at all; AADSTS53000 means a device identified itself but failed Intune compliance evaluation.' },
      { q: 'Why do Firefox users hit 50097 on Entra-joined laptops?', a: 'Firefox requires explicit Windows SSO/account-token integration settings enabled to pass the device Primary Refresh Token during Entra sign-in.' }
    ],
    relatedSlugs: [
      'aadsts53000-compliant-device-required-ca-logs',
      'aadsts53001-domain-joined-device-required-logs',
      'entra-token-protection-bound-token-logs'
    ]
  },
  {
    slug: 'aadsts50105-user-not-assigned-app-entra-logs',
    layoutVariant: 'playbook',
    seoTitle: 'AADSTS50105 App Assignment Log Guide',
    title: 'AADSTS50105 Forensics: Hunting Unassigned App Probes in Entra ID Logs',
    description: 'Investigate AADSTS50105 unassigned user errors in Entra ID sign-in logs to spot lateral SaaS enumeration after credential or AiTM compromise.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50105 user not assigned',
    mitreId: 'T1087',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'AADSTS50105 (EntitlementGrantsNotFound) indicates the signed-in user is not assigned to a role or group granting access to the requested Enterprise Application (Assignment required = Yes). While common when employees request new SaaS tools, clusters of 50105 across privileged admin apps or SSO portals reveal an attacker enumerating accessible targets using a hijacked account.',
    intro: [
      'When organizations lock down sensitive Enterprise Applications—such as Salesforce, Workday, GitHub Enterprise, AWS IAM Identity Center, or internal finance portals—by toggling Assignment Required to Yes, unauthorized users fail SSO with status.errorCode 50105.',
      'Crucially, Entra ID evaluates application assignment AFTER verifying the user’s identity. That makes AADSTS50105 a classic post-compromise reconnaissance artifact: once an adversary takes over an account via AiTM or password theft, they probe My Apps tiles, SSO bookmarks, or high-value admin portals to discover what privileges the victim holds.'
    ],
    deepDive: [
      'A legitimate employee typically hits 50105 once against a single tool they tried to open (e.g., Jira or Miro) and stops to file an IT access ticket. By contrast, a compromised identity systematically touches four or five high-value enterprise apps—Azure DevOps, AWS SSO, VPN, CyberArk, or HR payroll—within a short window, often from an unmanaged browser or proxy IP.',
      'Cross-referencing AADSTS50105 hits against errorCode 0 logins inside the same 15-minute window often pinpoints which apps were NOT restricted by Assignment Required and therefore gave the attacker quiet access.'
    ],
    scenario: 'At 02:41 UTC, a junior sales rep (sales.rep@contoso-demo.invalid) emits AADSTS50105 against AWS IAM Identity Center, GitHub Enterprise, and Snowflake within three minutes from 198.51.100.244. AuditVane flags AV-006 and AV-009; checking adjacent logs reveals an earlier AiTM errorCode 0 on Office 365, showing app assignment controls successfully halted lateral SaaS discovery.',
    fieldTable: [
      ['status.errorCode = 50105', 'User lacks Enterprise App assignment', 'User ALREADY authenticated before hitting gate'],
      ['appDisplayName', 'Enterprise App being probed', 'Sensitive apps (AWS, GitHub, PAM) elevate risk'],
      ['resourceDisplayName', 'Backend SaaS or API resource', 'Correlates multi-app enumeration patterns'],
      ['ipAddress / ASN', 'Network executing app probe', 'Foreign IP vs corporate egress confirms hijacker'],
      ['sessionId', 'Session reused across probed apps', 'Same sessionId hitting 3+ restricted apps = recon'],
      ['conditionalAccessStatus', 'CA verdict alongside assignment block', 'Verifies whether CA also flagged risk']
    ],
    comparisonTitle: 'Helpdesk Access Gap vs. Post-Compromise App Enumeration',
    comparisonHeaders: ['Characteristic', 'Normal Employee Request', 'Compromised Account Recon'],
    comparisonRows: [
      ['App Count', '1 app matching job function', '3+ unrelated sensitive SaaS/cloud/PAM portals'],
      ['Time of Day / IP', 'Business hours, compliant laptop, office IP', 'Off-hours, foreign VPS, unmanaged browser'],
      ['Auth Method', 'Normal PRT / SSO from My Apps', 'Recent 50074/0 AiTM or anomalous sessionId'],
      ['Follow-Up', 'User submits IT access ticket', 'Immediate pivot to SharePoint search or inbox rules']
    ],
    jsonTitle: 'Entra ID AADSTS50105 Unassigned Enterprise App JSON',
    jsonSample: '{\n  "id": "signin-50105-m13",\n  "createdDateTime": "2026-12-12T02:41:11Z",\n  "userPrincipalName": "sales.rep@contoso-demo.invalid",\n  "appDisplayName": "AWS IAM Identity Center",\n  "resourceDisplayName": "AWS IAM Identity Center",\n  "ipAddress": "198.51.100.244",\n  "clientAppUsed": "Browser",\n  "sessionId": "cc33dd44-0000-4000-8000-501050000013",\n  "conditionalAccessStatus": "notApplied",\n  "riskLevelDuringSignIn": "medium",\n  "status": {\n    "errorCode": 50105,\n    "failureReason": "Your administrator has configured the application to block users unless they are specifically granted access to the application.",\n    "additionalDetails": "The signed in user is not assigned to a role for the application."\n  }\n}',
    jsonWalkthrough: [
      'A sales representative probing AWS IAM Identity Center at 02:41 UTC from 198.51.100.244 proves the attacker already possessed a valid Entra session and searched for cloud-infrastructure pivot points.'
    ],
    commandTitle: 'KQL Hunt for Rapid Multi-App AADSTS50105 Enumeration',
    commandSample: '// Detect single accounts probing 3+ unassigned enterprise apps within 30 minutes\nSigninLogs\n| where TimeGenerated > ago(14d) and ResultType == "50105"\n| summarize AppCount=dcount(AppDisplayName), Apps=make_set(AppDisplayName, 8), IPs=make_set(IPAddress, 4) by UserPrincipalName, bin(TimeGenerated, 30m)\n| where AppCount >= 3\n| order by AppCount desc',
    commandOutputTitle: 'Sample KQL App-Enumeration Alert',
    commandOutputSample: 'TimeGenerated        UserPrincipalName               AppCount Apps                                           IPs\n-------------        -----------------               -------- ----                                           ---\n2026-12-12T02:30:00Z sales.rep@contoso-demo.invalid  3        ["AWS IAM Identity Center","GitHub","Snowflake"] ["198.51.100.244"]',
    triageSteps: [
      'Import Sign-In JSON into AuditVane and group 50105 hits by userPrincipalName and sessionId.',
      'List all errorCode 0 logins sharing that same sessionId or IP address to map what apps were accessible.',
      'If the user did not intentionally attempt those apps, initiate full session revocation and password reset.',
      'Review high-value SaaS Enterprise Applications to ensure Assignment Required = Yes is enforced tenant-wide.'
    ],
    verificationChecklist: [
      'Audited all accessible apps touched by the same sessionId prior to 50105.',
      'Verified no unauthorized OAuth consent (AV-005) or SharePoint download (AV-010) occurred.',
      'Confirmed sensitive cloud and admin SaaS apps enforce explicit group assignments.'
    ],
    pitfalls: [
      'Never grant temporary access in response to a 50105 alert without verifying the employee actually submitted the request; attackers rely on confused helpdesks fixing access errors.',
      'Note that some multi-tenant SaaS apps return 50105 even when internal RBAC denies access later inside the app.'
    ],
    faqs: [
      { q: 'Does AADSTS50105 mean the user’s password was already verified?', a: 'Yes. Entra checks user identity first and only evaluates Enterprise App role assignments afterward, making unrecognized 50105 hits a confirmed post-auth signal.' },
      { q: 'How do attackers discover unassigned apps to probe?', a: 'They browse My Apps bookmarks, search internal emails/SharePoint wikis for SSO links, or spray common enterprise SaaS application URLs.' },
      { q: 'Should all Enterprise Apps enable Assignment Required?', a: 'Yes for sensitive cloud, HR, finance, developer, and admin tools; it dramatically shrinks blast radius after a standard employee phish.' }
    ],
    relatedSlugs: [
      'aadsts65001-oauth-consent-missing-entra-logs',
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'entra-id-sign-in-error-codes-50126-50074-50076-53003-cheat-sheet'
    ]
  },
  {
    slug: 'aadsts50126-invalid-credentials-spray-hunting',
    layoutVariant: 'reference',
    seoTitle: 'AADSTS50126 Password Spray Log Guide',
    title: 'AADSTS50126 Reference: Hunting Password Sprays & Bad Logins in Entra ID Logs',
    description: 'Use AADSTS50126 Entra ID sign-in logs to distinguish distributed password sprays from everyday typos and pivot immediately to matching valid-password hits.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50126 invalid credentials',
    mitreId: 'T1110',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'AADSTS50126 (InvalidUserNameOrPassword) is Microsoft Entra ID’s generic authentication failure for either a wrong password or a mismatched credential pair. High-volume 50126 bursts across dozens of accounts from rotating residential proxies signal password spraying—and every spray triage must immediately check the same source IPs or ASNs for 50074, 50076, or 0 successes.',
    intro: [
      'Every enterprise tenant generates thousands of AADSTS50126 rows each month from ordinary typos, expired cached passwords, and mobile mail apps. Hidden inside that noise, however, sit low-and-slow password sprays trying one seasonal password across hundreds of employees per day to dodge Smart Lockout.',
      'Treating 50126 solely as a volumetric alert wastes analyst hours. Its true forensic power lies in correlation: using the source IP addresses, ASNs, and User-Agent signatures discovered in a 50126 spray to expose the one or two accounts that returned AADSTS50074 (valid password, MFA required) or errorCode 0.'
    ],
    deepDive: [
      'Modern password-spray frameworks randomize User-Agents or rotate IPs across residential proxy pools so per-IP counts look tiny—sometimes just one or two attempts per address. Hunting by autonomousSystemNumber, clientAppUsed, and distinct targeted UPNs per 1-hour bucket catches distributed sprays that simple per-IP thresholds miss.',
      'Always evaluate authenticationProtocol and clientAppUsed alongside 50126: bursts targeting Exchange ActiveSync, IMAP4, SMTP, or ROPC reveal attackers seeking single-factor endpoints that skip interactive browser Conditional Access prompts.'
    ],
    scenario: 'Over a 4-hour window, 198 distinct employees in contoso-demo.invalid record exactly one AADSTS50126 each from 14 addresses across a single proxy ASN (sample IP 203.0.113.66) targeting Browser and ROPC flows. AuditVane flags AV-006 and AV-009; pivoting on the same ASN reveals a single account hit AADSTS50074 halfway through the spray, allowing IR to reset that exposed password before MFA fatigue began.',
    fieldTable: [
      ['status.errorCode = 50126', 'Invalid username or password submitted', 'Broad distinct-UPN spread signals password spray'],
      ['autonomousSystemNumber', 'Network owner grouping rotating proxy IPs', 'Catches distributed sprays beating per-IP limits'],
      ['authenticationProtocol', 'OAuth2, ROPC, or legacy Exchange protocol', 'ROPC or legacy IMAP/SMTP sprays target MFA gaps'],
      ['userAgent', 'Browser or toolkit HTTP header', 'Identical stale UA across 50+ users signals botnet'],
      ['appId / appDisplayName', 'Target application ID during spray', 'OfficeHome, Graph CLI, or Exchange Online'],
      ['riskEventTypes_v2[]', 'Identity Protection spray detections', 'Correlates with passwordSpray signal']
    ],
    comparisonTitle: 'Single-User Typo vs. Distributed Password Spray (AADSTS50126)',
    comparisonHeaders: ['Metric', 'Everyday Employee Noise', 'Distributed Password Spray'],
    comparisonRows: [
      ['Distinct UPNs per Hour', '1 user', '20–500+ users touched once or twice each'],
      ['Attempts per User', '2–5 consecutive retries', 'Exactly 1–2 guesses per cycle to evade lockout'],
      ['Client App / Protocol', 'Matches employee Outlook/Edge baseline', 'ROPC, Azure CLI, or legacy ActiveSync/IMAP'],
      ['Correlated Error Codes', 'Followed by 0 on same home IP', 'Mixed with rare 50074/50076/53003/0 hits on same ASN']
    ],
    jsonTitle: 'Entra ID AADSTS50126 Password Spray Record JSON',
    jsonSample: '{\n  "id": "signin-50126-n14",\n  "createdDateTime": "2026-12-12T08:19:44Z",\n  "userPrincipalName": "eng.042@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "203.0.113.66",\n  "autonomousSystemNumber": 64496,\n  "clientAppUsed": "Other clients",\n  "authenticationProtocol": "ropc",\n  "conditionalAccessStatus": "notApplied",\n  "riskLevelDuringSignIn": "low",\n  "status": {\n    "errorCode": 50126,\n    "failureReason": "Error validating credentials due to invalid username or password."\n  }\n}',
    jsonWalkthrough: [
      'Grouping by autonomousSystemNumber (documentation ASN 64496) and authenticationProtocol (ropc) catches sprays even when every single request uses a fresh IP address.'
    ],
    commandTitle: 'KQL Query for Low-and-Slow Password Sprays & Valid-Password Cross-Check',
    commandSample: '// Detect distributed sprays by ASN and surface matching 50074/50076/0 hits\nSigninLogs\n| where TimeGenerated > ago(24h) and ResultType in ("50126", "50074", "50076", "53003", "0")\n| summarize BadPwd=countif(ResultType=="50126"), DistinctBadUsers=dcountif(UserPrincipalName, ResultType=="50126"), ValidHitUsers=make_set_if(UserPrincipalName, ResultType in ("50074","50076","53003","0"), 10), DistinctIPs=dcount(IPAddress) by AutonomousSystemNumber, AuthenticationProtocol\n| where DistinctBadUsers >= 15\n| order by DistinctBadUsers desc',
    commandOutputTitle: 'Sample KQL Distributed Spray Output',
    commandOutputSample: 'AutonomousSystemNumber AuthenticationProtocol BadPwd DistinctBadUsers ValidHitUsers                    DistinctIPs\n---------------------- ---------------------- ------ ---------------- -------------                    -----------\n64496                  ropc                   198    198              ["qa.lead@contoso-demo.invalid"] 14',
    triageSteps: [
      'Load Entra Sign-In JSON exports into AuditVane and review AV-006 alongside AV-002 legacy-auth detections.',
      'Pivot on every ASN, User-Agent, and appId appearing in the 50126 wave to hunt for 50074, 50076, 53003, or errorCode 0 hits.',
      'Reset passwords immediately for any account that reached 50074, 50076, 50079, or 53003 from the spraying ASN.',
      'Verify legacy authentication and ROPC grants are blocked via Conditional Access policies.'
    ],
    verificationChecklist: [
      'Audited entire spray ASN for hidden 50074/50076/50079/53003 valid-password hits.',
      'Confirmed zero unauthorized errorCode 0 sessions spawned during the spray window.',
      'Enforced Microsoft Entra Password Protection custom banned-password list.'
    ],
    pitfalls: [
      'Never suppress AADSTS50126 alerts simply because per-IP hit counts stay under five; residential-proxy botnets routinely send one guess per IP.',
      'Beware spraying against non-existent usernames mixed with real accounts—combine 50126 and 50034 counts to measure total campaign scope.'
    ],
    faqs: [
      { q: 'Does AADSTS50126 confirm a username exists?', a: 'Depending on the flow and federation setup, Entra returns 50126 for wrong passwords on valid users (while invalid cloud users often trigger 50034 or masked responses).' },
      { q: 'Why do attackers prefer low-and-slow sprays over brute forcing one account?', a: 'Testing one password per user across hundreds of employees avoids Smart Lockout thresholds (50053) while still harvesting weak reused passwords.' },
      { q: 'Which error codes prove a password spray succeeded against a password?', a: '50074, 50076, 50079, 53003, and 0 originating from the same spraying ASN confirm the submitted password matched.' }
    ],
    relatedSlugs: [
      'password-spray-smart-lockout-entra-triage',
      'aadsts50053-entra-smart-lockout-forensics',
      'aadsts50074-strong-auth-mfa-required-triage'
    ]
  },
  {
    slug: 'aadsts50131-conditional-access-error-entra',
    layoutVariant: 'walkthrough',
    seoTitle: 'AADSTS50131 CA Evaluation Error Guide',
    title: 'AADSTS50131 Walkthrough: Troubleshooting Conditional Access Failure Logs',
    description: 'Decode AADSTS50131 Conditional Access failure logs in Entra ID to separate risky sign-in blocks from policy evaluation glitches and device state mismatches.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50131 conditional access',
    mitreId: 'T1078',
    relatedRules: ['AV-006'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'AADSTS50131 (ConditionalAccessFailed) indicates Microsoft Entra ID halted sign-in because Conditional Access evaluation failed—typically due to a device compliance failure, suspicious activity verdict, or a policy condition mismatch preventing token issuance. In DFIR, inspect appliedConditionalAccessPolicies and Identity Protection risk levels immediately because external 50131 blocks frequently prove valid credentials collided with policy controls.',
    intro: [
      'While AADSTS53003 represents the most common explicit Conditional Access block, Entra ID also emits AADSTS50131 when Conditional Access evaluation denies a session broadly across device state, session anomalies, or policy grant failures. Administrators often confuse it with an internal outage because the error message mentions failed sign-in criteria rather than naming a specific policy.',
      'During incident response, AADSTS50131 requires inspecting the nested appliedConditionalAccessPolicies array inside raw JSON rather than reading status.failureReason alone. That nested record tells you whether a user hit an intended compliance/risk control or encountered a genuine policy-misconfiguration outage.'
    ],
    deepDive: [
      'For threat hunters, the critical question is who caused 50131: an authorized laptop whose Intune health check lapsed, or a foreign proxy attempting to authenticate with a phished password? Checking autonomousSystemNumber, userAgent, and deviceDetail.deviceId side by side resolves that question rapidly.',
      'When 50131 triggers due to risk-based Conditional Access blocking suspicious activity, remember the credential check already passed—triggering mandatory password rotation if the IP is unfamiliar.'
    ],
    scenario: 'At 17:44 UTC, a product manager (pm.cloud@contoso-demo.invalid) emits four AADSTS50131 blocks from 192.0.2.177 targeting Microsoft Teams web. Examining appliedConditionalAccessPolicies inside AuditVane shows a High-Risk Sign-In Block policy evaluated failure alongside riskLevelDuringSignIn = high. Because the manager was logged on locally from 203.0.113.25 at the exact same moment, IR resets credentials immediately.',
    fieldTable: [
      ['status.errorCode = 50131', 'Conditional Access evaluation failed', 'Indicates device, risk, or access criteria blocked login'],
      ['appliedConditionalAccessPolicies[]', 'Per-policy result & grant controls', 'Identifies exact CA rule triggering block'],
      ['riskLevelDuringSignIn', 'Real-time Identity Protection risk', 'High/Medium confirms suspicious activity block'],
      ['deviceDetail.isCompliant', 'Endpoint compliance assessment', 'False highlights device-gate rejection'],
      ['ipAddress / location', 'Client origin triggering CA failure', 'Foreign ASN differentiates attacker from user'],
      ['conditionalAccessStatus = failure', 'Aggregate CA evaluation outcome', 'Flagged automatically by AuditVane AV-006']
    ],
    comparisonTitle: 'AADSTS50131 vs. AADSTS53003 Conditional Access Blocks',
    comparisonHeaders: ['Dimension', 'AADSTS50131', 'AADSTS53003'],
    comparisonRows: [
      ['Primary Scope', 'Broad CA / device / risk criteria evaluation failed', 'Explicit CA policy block rule denied token issuance'],
      ['Typical Cause', 'Device state, risk rule, or policy evaluation mismatch', 'Named location block, legacy auth block, or user block'],
      ['Password Status', 'Frequently valid if CA fired post-auth', 'Frequently valid unless blocked pre-auth by client policy'],
      ['Primary Inspection Field', 'appliedConditionalAccessPolicies + risk details', 'appliedConditionalAccessPolicies + enforcedControls']
    ],
    jsonTitle: 'Entra ID AADSTS50131 Conditional Access Failure JSON',
    jsonSample: '{\n  "id": "signin-50131-o15",\n  "createdDateTime": "2026-12-13T17:44:02Z",\n  "userPrincipalName": "pm.cloud@contoso-demo.invalid",\n  "appDisplayName": "Microsoft Teams Web Client",\n  "ipAddress": "192.0.2.177",\n  "conditionalAccessStatus": "failure",\n  "riskLevelDuringSignIn": "high",\n  "appliedConditionalAccessPolicies": [\n    { "displayName": "CA-Block-High-Risk-SignIns", "result": "failure", "enforcedGrantControls": ["Block"] }\n  ],\n  "status": {\n    "errorCode": 50131,\n    "failureReason": "Sign-in was blocked because it came from an IP address or device state failing Conditional Access requirements."\n  }\n}',
    jsonWalkthrough: [
      'Even without opening the Entra portal UI, the appliedConditionalAccessPolicies object inside raw JSON proves CA-Block-High-Risk-SignIns enforced Block on 192.0.2.177.'
    ],
    commandTitle: 'KQL Query Expanding Failing Policies on AADSTS50131',
    commandSample: '// Expand appliedConditionalAccessPolicies to pinpoint exact blocking rule for 50131\nSigninLogs\n| where TimeGenerated > ago(7d) and ResultType == "50131"\n| mv-expand Policy=ConditionalAccessPolicies\n| where Policy.result == "failure"\n| summarize Blocks=count(), Users=dcount(UserPrincipalName) by PolicyName=tostring(Policy.displayName), RiskLevelDuringSignIn\n| order by Blocks desc',
    commandOutputTitle: 'Sample KQL Failing Policy Summary',
    commandOutputSample: 'PolicyName                 RiskLevelDuringSignIn Blocks Users\n----------                 --------------------- ------ -----\nCA-Block-High-Risk-SignIns high                  12     4\nCA-Require-Compliant-Dev   none                  47     19',
    triageSteps: [
      'Drop Entra Sign-In JSON exports into AuditVane and filter for AV-006 / errorCode 50131.',
      'Expand appliedConditionalAccessPolicies to identify which exact policy failed.',
      'Separate device-compliance noise (riskLevel none, known deviceId) from foreign high-risk IP blocks.',
      'Reset passwords and inspect sessions whenever 50131 blocks originated from unrecognized external infrastructure.'
    ],
    verificationChecklist: [
      'Reviewed appliedConditionalAccessPolicies for every high-risk 50131 hit.',
      'Confirmed password reset executed for externally compromised accounts.',
      'Verified no policy exclusion groups allowed the same attacker IP onto secondary apps.'
    ],
    pitfalls: [
      'Avoid treating all 50131 events as harmless policy blocks; always split low-risk compliance failures on managed laptops from high-risk external IP attempts.',
      'Watch out for Report-Only policies accidentally misread as enforcing blocks—only result == failure enforces denial.'
    ],
    faqs: [
      { q: 'What causes AADSTS50131 instead of AADSTS53003?', a: 'Entra returns 50131 across certain CA evaluation failures tied to device posture, suspicious activity checks, or conditional rules, while 53003 marks explicit block policy denials.' },
      { q: 'Should I reset a user’s password after an external 50131?', a: 'Yes—if the source IP or device is unauthorized and authentication details show credentials passed before CA fired.' },
      { q: 'Where can I see which policy caused 50131?', a: 'Inspect the Conditional Access tab in Entra portal or expand appliedConditionalAccessPolicies in raw JSON / KQL.' }
    ],
    relatedSlugs: [
      'aadsts53003-conditional-access-block-triage',
      'conditional-access-status-failure-success-notapplied-forensic-guide',
      'entra-id-identity-protection-risk-levels-and-risk-detections-explained'
    ]
  },
  {
    slug: 'aadsts50133-session-revoked-token-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'AADSTS50133 Session Revoked Log Guide',
    title: 'AADSTS50133 Hunting: Tracing Revoked SSO Sessions in Entra ID Sign-In Logs',
    description: 'Hunt AADSTS50133 revoked session errors in Entra ID sign-in logs to confirm containment held and expose lingering stolen cookies retrying after reset.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50133 session revoked',
    mitreId: 'T1550',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'AADSTS50133 (SsoArtifactInvalidOrExpired) indicates a single sign-on session artifact—such as an ESTSAUTH cookie or refresh token—is no longer valid because the user’s password changed, expired, or sessions were revoked. In IR verification, external AADSTS50133 hits prove containment successfully cut off stolen session cookies while exposing the exact attacker IPs still replaying them.',
    intro: [
      'When defenders execute Revoke-MgUserSignInSession or reset a compromised employee’s password, Entra ID advances the account’s refreshTokensValidFromDateTime timestamp. Every older session cookie or SSO artifact created before that cutoff stops authenticating and returns status.errorCode 50133.',
      'During post-incident monitoring, AADSTS50133 shifts from being an error message to serving as a vital threat-intelligence feed. Normal corporate laptops prompt employees to re-enter passwords once, whereas attackers holding stolen AiTM cookie jars keep firing automated replays from VPS nodes—lighting up 50133 without gaining access.'
    ],
    deepDive: [
      'Differentiate AADSTS50133 from AADSTS50173 cleanly: while both track revoked artifacts post-password change or sign-out, 50133 specifically targets invalidated SSO cookies and session artifacts, whereas 50173 commonly appears on OAuth refresh-token grants rejected during non-interactive exchange.',
      'Because attackers frequently share cookie-replay proxies across multiple victims inside the same campaign, pivoting on every foreign IP throwing AADSTS50133 can uncover secondary compromised employees in the same tenant.'
    ],
    scenario: 'Following a password reset for a finance controller (fin.ctrl@contoso-demo.invalid) at 13:00 UTC, corporate laptops sign back in cleanly by 13:08 UTC. Over the next six hours, however, 198.51.100.161 generates 11 AADSTS50133 errors hitting Outlook on the Web using python-requests/2.32.3. AuditVane confirms containment held via AV-003 and AV-006 while handing SOC a clean IOC IP to sweep tenant-wide.',
    fieldTable: [
      ['status.errorCode = 50133', 'SSO session artifact invalid/revoked', 'External retry confirms stolen cookie neutralized'],
      ['sessionId', 'Original session GUID invalidated', 'Link backwards to identify patient-zero phish'],
      ['ipAddress / ASN', 'Host still replaying revoked SSO cookie', 'Foreign VPS IP yields fresh campaign IOC'],
      ['userAgent', 'Client attempting revoked replay', 'Scripted UA confirms automated attacker tooling'],
      ['createdDateTime vs reset time', 'Offset after IR containment action', 'Post-reset retries confirm revocation worked'],
      ['appDisplayName', 'Service targeted by revoked cookie', 'OWA, Teams, or SharePoint replay targets']
    ],
    comparisonTitle: 'Post-Containment AADSTS50133 Activity Comparison',
    comparisonHeaders: ['Signal', 'Authorized Employee Re-Login', 'Attacker Revoked-Cookie Replay'],
    comparisonRows: [
      ['IP / Location', 'Employee office/home ISP baseline', 'Foreign proxy/VPS previously tied to AiTM'],
      ['Follow-Up', 'Single errorCode 0 after typing new password', 'Repeated 50133 failures with zero interactive 0'],
      ['User-Agent', 'Standard managed Edge/Chrome/Outlook', 'python-requests, axios, or stale proxy UA'],
      ['Other Accounts', 'No activity against unrelated employees', 'Same IP also probes other users in tenant']
    ],
    jsonTitle: 'Entra ID AADSTS50133 Revoked SSO Artifact JSON',
    jsonSample: '{\n  "id": "signin-50133-p16",\n  "createdDateTime": "2026-12-13T16:12:30Z",\n  "userPrincipalName": "fin.ctrl@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "198.51.100.161",\n  "clientAppUsed": "Browser",\n  "userAgent": "python-requests/2.32.3",\n  "conditionalAccessStatus": "notApplied",\n  "riskLevelDuringSignIn": "medium",\n  "status": {\n    "errorCode": 50133,\n    "failureReason": "The session is not valid due to password expiration or recent password change.",\n    "additionalDetails": "The SSO artifact presented is invalid or revoked."\n  }\n}',
    jsonWalkthrough: [
      'A revoked SSO artifact replayed three hours after password reset using python-requests/2.32.3 confirms both that the attacker once held a live session and that containment successfully severed it.'
    ],
    commandTitle: 'KQL Query Pivoting on Revoked-Cookie IOCs After Containment',
    commandSample: '// Find external IPs generating 50133 after resets and inspect if they hit other active accounts\nlet ReplayIPs = union SigninLogs, AADNonInteractiveUserSignInLogs\n| where TimeGenerated > ago(7d) and ResultType == "50133"\n| distinct IPAddress;\nSigninLogs | where TimeGenerated > ago(14d) and IPAddress in (ReplayIPs) and ResultType == "0"\n| summarize Successes=count(), Users=make_set(UserPrincipalName, 10) by IPAddress\n| order by Successes desc',
    commandOutputTitle: 'Sample KQL Secondary Victim Discovery Output',
    commandOutputSample: 'IPAddress       Successes Users\n---------       --------- -----\n198.51.100.161  4         ["fin.ctrl@contoso-demo.invalid","ap.backup@contoso-demo.invalid"]',
    triageSteps: [
      'Check both interactive and non-interactive Entra Sign-In JSON exports in AuditVane after every password reset.',
      'Confirm the revoked sessionId matches the attacker’s compromised session rather than only employee laptops.',
      'Pivot on every anomalous IP throwing 50133 across the prior 14 days to find secondary victims.',
      'Verify non-CAE legacy tokens did not survive if a separate OAuth app grant remained active.'
    ],
    verificationChecklist: [
      'Zero unexpected errorCode 0 logins occurred after the revocation timestamp.',
      'Pivoted on all anomalous 50133 IPs across other tenant users.',
      'Audited lingering OAuth permissions (AV-005) and MFA methods (AV-004).'
    ],
    pitfalls: [
      'Wait 5–10 minutes after calling Revoke-MgUserSignInSession before concluding containment failed—some non-CAE tokens take a brief propagation interval or wait until next refresh to throw 50133/50173.',
      'Normal employee password changes routinely trigger a brief wave of 50133 on mobile Outlook and Teams tabs until refreshed.'
    ],
    faqs: [
      { q: 'Does AADSTS50133 prove my containment worked?', a: 'Yes, it shows Entra rejected an older SSO artifact issued prior to password reset or revocation—always verify no fresh errorCode 0 followed from the attacker IP.' },
      { q: 'What is the difference between AADSTS50133 and AADSTS50173?', a: 'Both flag revoked authentication state, with 50133 centering on SSO session artifacts and 50173 centering on revoked OAuth refresh tokens or grants.' },
      { q: 'Can attackers bypass 50133 if they added an OAuth app?', a: 'Yes—application permissions using client credentials or freshly consented independent tokens survive user password resets until explicitly removed.' }
    ],
    relatedSlugs: [
      'aadsts50173-revoked-token-post-password-reset',
      'estsauthpersistent-cookie-theft-entra-logs',
      'continuous-access-evaluation-cae-entra-logs'
    ]
  },
  {
    slug: 'aadsts50140-kmsi-interrupt-aitm-analysis',
    layoutVariant: 'playbook',
    seoTitle: 'AADSTS50140 KMSI Interrupt AiTM Guide',
    title: 'AADSTS50140 Forensics: Keep Me Signed In Prompts & AiTM Session Correlation',
    description: 'Analyze AADSTS50140 Keep Me Signed In interrupts in Entra ID logs to spot persistent ESTSAUTHPERSISTENT cookie issuance during AiTM phishing attacks.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50140 KMSI interrupt',
    mitreId: 'T1557',
    relatedRules: ['AV-006', 'AV-003'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'AADSTS50140 (KmsiInterrupt) is an informational interrupt emitted when Microsoft Entra ID displays the "Keep me signed in?" prompt after authentication succeeds. In AiTM forensics, AADSTS50140 marks the critical instant right before Entra issues a long-lived ESTSAUTHPERSISTENT cookie—making external proxy 50140 events high-signal proof of credential and MFA completion.',
    intro: [
      'Every Microsoft 365 user has seen the "Stay signed in?" screen after entering a password and approving MFA. Behind the scenes, Microsoft Entra ID pauses the login right there and writes status.errorCode 50140 into Sign-In logs while awaiting the user’s Yes or No click.',
      'Because the login has not finished yet, dashboards frequently lump 50140 into benign interrupts or failures. In reality, AADSTS50140 sits strictly AFTER both password and MFA succeeded—and when an attacker’s reverse proxy automates clicking Yes, it upgrades a fleeting session into a persistent ESTSAUTHPERSISTENT cookie.'
    ],
    deepDive: [
      'Modern AiTM phishing kits often auto-answer the KMSI prompt silently or forward it seamlessly to the victim while intercepting the resulting cookie header. Tracing correlationId from 50140 to the next errorCode 0 reveals sub-second automated approval latency (often under 500 milliseconds), which no human reader produces naturally.',
      'Even if the user notices something odd on the KMSI screen and closes their browser tab—leaving 50140 with no errorCode 0 afterward—the occurrence of 50140 from an external proxy IP still confirms BOTH password AND MFA were already surrendered to the adversary.'
    ],
    scenario: 'At 10:22:04 UTC, an executive (vp.sales@contoso-demo.invalid) emits AADSTS50140 from 203.0.113.188 after clicking a spoofed PDF lure. At 10:22:05 UTC—less than one second later—errorCode 0 completes with persistent cookie issuance, followed immediately by My Sign-Ins access. AuditVane links AV-006 and AV-004 on the timeline, showing an automated AiTM kit auto-accepting the KMSI interrupt.',
    fieldTable: [
      ['status.errorCode = 50140', 'Keep Me Signed In (KMSI) interrupt displayed', 'Password AND MFA already passed before prompt'],
      ['correlationId', 'Links KMSI prompt to final token issuance', 'Sub-second 50140 -> 0 flags automated click'],
      ['ipAddress / ASN', 'Network answering KMSI screen', 'Hosting VPS or proxy confirms AiTM relay'],
      ['userAgent', 'Browser or kit header answering prompt', 'Mismatched UA vs initial auth exposes proxy'],
      ['isInteractive = true', 'Front-channel browser interrupt', 'Appears in interactive SigninLogs JSON'],
      ['authenticationRequirement', 'multiFactorAuthentication satisfied', 'Confirms second factor completed prior to 50140']
    ],
    comparisonTitle: 'Human KMSI Choice vs. Automated AiTM Proxy Approval',
    comparisonHeaders: ['Telemetry Pattern', 'Normal Human Browser', 'AiTM Reverse-Proxy Kit'],
    comparisonRows: [
      ['50140 -> 0 Elapsed Time', '1–10+ seconds human reading/click delay', 'Often under 1 second (auto-submitted POST)'],
      ['Source IP / ASN', 'Known office or home ISP address', 'Cloud VPS, CDN worker, or residential proxy'],
      ['Post-0 App Target', 'Requested app (Outlook, SharePoint, Teams)', 'Immediate pivot to My Sign-Ins or OWA recon'],
      ['Session Lifetime', 'Matches device baseline', 'Persistent ESTSAUTHPERSISTENT replayed from 2nd IP']
    ],
    jsonTitle: 'Entra ID AADSTS50140 KMSI Interrupt JSON Record',
    jsonSample: '{\n  "id": "signin-50140-q17",\n  "createdDateTime": "2026-12-14T10:22:04Z",\n  "userPrincipalName": "vp.sales@contoso-demo.invalid",\n  "appDisplayName": "Microsoft Office 365 Portal",\n  "ipAddress": "203.0.113.188",\n  "correlationId": "dd44ee55-0000-4000-8000-501400000017",\n  "clientAppUsed": "Browser",\n  "conditionalAccessStatus": "success",\n  "riskLevelDuringSignIn": "medium",\n  "status": {\n    "errorCode": 50140,\n    "failureReason": "This occurred due to \'Keep me signed in\' interrupt when the user was signing-in.",\n    "additionalDetails": "Informational interrupt awaiting user KMSI choice."\n  }\n}',
    jsonWalkthrough: [
      'Notice conditionalAccessStatus already reads success on an errorCode 50140 row: both credentials and MFA passed before the KMSI prompt rendered on 203.0.113.188.'
    ],
    commandTitle: 'KQL Query Detecting Rapid Proxy KMSI Approvals (50140 -> 0)',
    commandSample: '// Detect suspicious KMSI prompts from unmanaged devices or rapid automated approvals\nlet Kmsi = SigninLogs | where TimeGenerated > ago(7d) and ResultType == "50140" | project KmsiTime=TimeGenerated, UserPrincipalName, IPAddress, CorrelationId, IsCompliant=tostring(DeviceDetail.isCompliant);\nlet Done = SigninLogs | where TimeGenerated > ago(7d) and ResultType == "0" | project DoneTime=TimeGenerated, CorrelationId, AppDisplayName;\nKmsi | join kind=inner Done on CorrelationId\n| extend DelayMs = datetime_diff("millisecond", DoneTime, KmsiTime)\n| where IsCompliant != "true" and DelayMs between (0 .. 1500)\n| project KmsiTime, DoneTime, DelayMs, UserPrincipalName, IPAddress, AppDisplayName',
    commandOutputTitle: 'Sample KQL Automated KMSI Approval Output',
    commandOutputSample: 'KmsiTime             DoneTime             DelayMs UserPrincipalName             IPAddress       AppDisplayName\n--------             --------             ------- -----------------             ---------       --------------\n2026-12-14T10:22:04Z 2026-12-14T10:22:05Z 410     vp.sales@contoso-demo.invalid 203.0.113.188   Microsoft Office 365 Portal',
    triageSteps: [
      'Load Entra Sign-In JSON exports into AuditVane and trace every external 50140 by correlationId.',
      'Check elapsed time between 50140 and subsequent errorCode 0, plus any User-Agent shift.',
      'Treat any orphaned external-IP 50140 (even without errorCode 0) as a full password and MFA compromise event.',
      'Execute Revoke-MgUserSignInSession immediately, rotate password, and review disabling persistent browser sessions via Conditional Access.'
    ],
    verificationChecklist: [
      'Revoked all sessions to invalidate any ESTSAUTHPERSISTENT cookie minted after 50140.',
      'Audited My Sign-Ins MFA changes (AV-004) and Exchange rules (AV-001).',
      'Evaluated Conditional Access persistent browser session control (Never persistent on unmanaged devices).'
    ],
    pitfalls: [
      'Do not filter out AADSTS50140 as "informational noise" inside SIEM ingestion rules; doing so erases valuable mid-AiTM timing signatures.',
      'Note that hiding the KMSI UI prompt tenant-wide does not block AiTM kits from capturing non-persistent ESTSAUTH cookies, though disabling persistence reduces long-term cookie replay longevity.'
    ],
    faqs: [
      { q: 'Are password and MFA already satisfied when AADSTS50140 fires?', a: 'Yes—KMSI appears only after primary credentials, MFA, and Conditional Access grant controls complete.' },
      { q: 'If the user closes the tab at AADSTS50140, are they safe?', a: 'No if it ran through an AiTM proxy. The attacker already observed the valid password and MFA verification, so reset credentials and revoke sessions immediately.' },
      { q: 'How does disabling persistent browser sessions help?', a: 'Configuring CA to prevent persistent sessions on unmanaged browsers shortens cookie lifetimes, though phishing-resistant MFA (FIDO2) remains the primary AiTM defense.' }
    ],
    relatedSlugs: [
      'aadsts50199-cmsi-interrupt-aitm-correlation',
      'estsauthpersistent-cookie-theft-entra-logs',
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs'
    ]
  },
  {
    slug: 'aadsts50144-hybrid-ad-password-expired-logs',
    layoutVariant: 'reference',
    seoTitle: 'AADSTS50144 Hybrid AD Expiry Log Guide',
    title: 'AADSTS50144 Reference: Expired On-Premises AD Passwords in Entra ID Logs',
    description: 'Decode AADSTS50144 hybrid Active Directory password expiry events in Entra ID sign-in logs to spot breached legacy passwords in PTA and AD FS environments.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50144 AD password expired',
    mitreId: 'T1078',
    relatedRules: ['AV-006'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'AADSTS50144 (InvalidPasswordExpiredOnPremPassword) means a synchronized hybrid user submitted a valid on-premises Active Directory password that has expired in AD. Forensically, any external AADSTS50144 proves the caller possessed the account’s actual AD credential—requiring urgent triage for old breach-dump reuse, dormant service accounts, and Pass-through Authentication exposure.',
    intro: [
      'Organizations linking on-premises Active Directory to Microsoft Entra ID via Pass-through Authentication (PTA) or federated trust validate user credentials against local domain controllers. When a synchronized account’s AD password hits its expiration date, Entra records status.errorCode 50144 rather than the cloud-only 50055 code.',
      'For hybrid incident responders, AADSTS50144 carries a subtle warning: because AD verifies the password before returning the expiry flag, an unexpected external 50144 event confirms a threat actor typed the correct expired on-premises AD password—meaning the same pattern or incremented variant could already work on VPN or internal systems.'
    ],
    deepDive: [
      'Hackers regularly abuse predictable corporate rotation patterns (such as incrementing season names or trailing digits). Spotting AADSTS50144 from an external VPS gives defenders early warning to verify whether an account rotated from Summer2026! to Autumn2026!—and to block weak variants using Entra Password Protection on-premises agents.',
      'Also watch for service or manufacturing-floor accounts suddenly triggering 50144 across multiple cloud apps, which helps separate planned rotation outages from targeted external credential stuffing.'
    ],
    scenario: 'At 04:12 UTC, a plant engineer (plant.eng@contoso-demo.invalid) emits AADSTS50144 from 198.51.100.39 via Office 365 SharePoint Online. Checking AuditVane AV-006 flags the mismatch against the plant’s static corporate egress. The SOC confirms the credential came from a 2025 third-party breach dump, inspects AD VPN logs for incremented-password attempts, and forces a full random AD password reset with MFA re-verification.',
    fieldTable: [
      ['status.errorCode = 50144', 'On-premises AD password matched but expired', 'Proves caller held valid historic AD credential'],
      ['authenticationDetails[]', 'Shows PTA / federated password check result', 'Confirms exact domain verification step'],
      ['ipAddress / ASN', 'Source attempting hybrid AD credential', 'External VPS vs plant/VPN egress flags breach list'],
      ['userAgent', 'Client carrying expired AD password', 'Scripted UA signals automated credential stuffing'],
      ['clientAppUsed', 'Legacy vs modern client entry point', 'Legacy auth hits indicate VPN/mail spray lists'],
      ['riskLevelAggregated', 'Overall Identity Protection user risk', 'Check alongside leakedCredentials detections']
    ],
    comparisonTitle: 'Hybrid Password Expiry Codes & Source Authority',
    comparisonHeaders: ['Error Code', 'Password Store', 'Key Security Action'],
    comparisonRows: [
      ['50144', 'On-premises Active Directory (PTA / hybrid)', 'Check AD VPN/RDP logs for incremented password reuse'],
      ['50055', 'Cloud-only Entra ID password store', 'Check cloud SSPR audit events & rotate password'],
      ['50056', 'No cloud password hash stored', 'Verify PHS sync health or federated bypass probing'],
      ['50126', 'Password invalid against store', 'Group by ASN for distributed spray hunting']
    ],
    jsonTitle: 'Entra ID AADSTS50144 Expired On-Prem AD Password JSON',
    jsonSample: '{\n  "id": "signin-50144-r18",\n  "createdDateTime": "2026-12-14T04:12:50Z",\n  "userPrincipalName": "plant.eng@contoso-demo.invalid",\n  "appDisplayName": "Office 365 SharePoint Online",\n  "ipAddress": "198.51.100.39",\n  "clientAppUsed": "Browser",\n  "conditionalAccessStatus": "notApplied",\n  "riskLevelDuringSignIn": "medium",\n  "status": {\n    "errorCode": 50144,\n    "failureReason": "The user\'s password is expired.",\n    "additionalDetails": "The user\'s on-premises Active Directory password has expired."\n  }\n}',
    jsonWalkthrough: [
      'Even though SharePoint denied entry, additionalDetails explicitly confirms an on-premises AD password match—prompting cross-correlation with local VPN and Domain Controller logs.'
    ],
    commandTitle: 'KQL Hunt for External AADSTS50144 Breached-Credential Hits',
    commandSample: '// Isolate external 50144 events outside corporate named ranges or known user IPs\nSigninLogs\n| where TimeGenerated > ago(30d) and ResultType == "50144"\n| summarize Hits=count(), DistinctIPs=dcount(IPAddress), IPs=make_set(IPAddress, 5) by UserPrincipalName, ClientAppUsed\n| where DistinctIPs >= 2 or ClientAppUsed in ("Other clients", "IMAP4", "SMTP")\n| order by Hits desc',
    commandOutputTitle: 'Sample KQL Hybrid Expiry Triage Table',
    commandOutputSample: 'UserPrincipalName               ClientAppUsed Hits DistinctIPs IPs\n-----------------               ------------- ---- ----------- ---\nplant.eng@contoso-demo.invalid  Browser       6    2           ["198.51.100.39","203.0.113.11"]',
    triageSteps: [
      'Filter Entra Sign-In JSON exports in AuditVane for status.errorCode 50144.',
      'Compare source IPs and User-Agents against corporate VPN/branch egress ranges.',
      'Search on-premises AD and VPN logs for successful logins using rotated variants of the expired password.',
      'Force a random password reset in AD and ensure Entra Password Protection on-premises agents block predictable seasonal patterns.'
    ],
    verificationChecklist: [
      'Checked on-premises VPN/AD logs for credential-stuffing spillover from the 50144 IP.',
      'Verified SSPR writeback permissions prevented unauthorized remote resets.',
      'Confirmed non-interactive service accounts moved away from expiring user passwords.'
    ],
    pitfalls: [
      'Do not rely solely on AD expiry to neutralize a breached password—threat actors immediately test predictable incremented suffixes against VPN and OWA.',
      'Check if EnforceCloudPasswordPolicyForPasswordSyncedUsers is enabled when evaluating PHS vs PTA expiry behaviors.'
    ],
    faqs: [
      { q: 'Why did Entra emit AADSTS50144 instead of AADSTS50055?', a: '50144 reflects an expired on-premises Active Directory password evaluated during hybrid authentication, while 50055 reflects an expired cloud-managed Entra password.' },
      { q: 'Does AADSTS50144 confirm the user’s old AD password leaked?', a: 'If the source IP is unauthorized, yes—AD verified the supplied string matched the expired password hash before emitting the expiry error.' },
      { q: 'How do I prevent password-spray hits via expired passwords?', a: 'Use Microsoft Entra Password Protection, deploy phishing-resistant MFA, and disable legacy protocols hitting PTA agents.' }
    ],
    relatedSlugs: [
      'aadsts50055-expired-password-entra-sign-in',
      'aadsts50056-invalid-null-password-entra-logs',
      'password-spray-smart-lockout-entra-triage'
    ]
  },
  {
    slug: 'aadsts50158-external-security-challenge-entra',
    layoutVariant: 'walkthrough',
    seoTitle: 'AADSTS50158 External Challenge Log Guide',
    title: 'AADSTS50158 Walkthrough: External Security Challenge Errors in Entra Logs',
    description: 'Trace AADSTS50158 external security challenge errors in Entra ID sign-in logs across cross-tenant B2B access, federated MFA claims, and Conditional Access.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50158 external security challenge',
    mitreId: 'T1078',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'AADSTS50158 (ExternalSecurityChallengeNotSatisfied) indicates an external security challenge—such as cross-tenant MFA, custom authentication controls, Terms of Use, or third-party IdP verification—was required but not satisfied before token issuance. In DFIR, investigate whether cross-tenant trust gaps blocked an unauthorized B2B guest or interrupted a legitimate partner federation flow.',
    intro: [
      'When organizations enforce custom controls, partner-tenant Terms of Use, or cross-tenant MFA trust settings for B2B collaboration and federated identities (Okta, Ping, AD FS), Microsoft Entra ID delegates part of the verification outside its native MFA screen. If that external control fails to return a satisfied claim, Entra logs status.errorCode 50158.',
      'During incident response, AADSTS50158 sits right at the boundary between tenants and identity providers. Unexpected spikes against SharePoint, Teams, or Dataverse reveal external guests or federated users attempting access without meeting required assurance claims.'
    ],
    deepDive: [
      'Pay close attention to crossTenantAccessType, homeTenantId, and resourceTenantId alongside 50158. Anomalous guest accounts hitting external security challenges from proxy ASNs may reflect compromised partner organizations attempting lateral B2B movement into your shared SharePoint sites.',
      'By contrast, widespread 50158 bursts impacting internal federated employees immediately after an Okta or AD FS certificate rotation point to missing authnmethodsreferences claims rather than an intrusion.'
    ],
    scenario: 'At 19:14 UTC, a compromised vendor guest (partner.ext#EXT#@contoso-demo.invalid) attempts to open a shared M&A SharePoint library from 192.0.2.230 and hits AADSTS50158 because the resource tenant requires trusted MFA claims and Terms of Use acceptance. AuditVane surfaces AV-006 and highlights cross-tenant mismatch, enabling IR to notify the partner SOC and revoke guest collaboration until remediated.',
    fieldTable: [
      ['status.errorCode = 50158', 'External security challenge not satisfied', 'Cross-tenant MFA, ToU, or custom control failed'],
      ['crossTenantAccessType', 'b2bCollaboration or passthrough', 'Distinguishes guest B2B from member login'],
      ['homeTenantId / resourceTenantId', 'Origin vs target Entra tenant GUID', 'Pinpoints compromised external partner tenant'],
      ['appliedConditionalAccessPolicies[]', 'CA policy invoking external control', 'Names exact ToU, MFA trust, or custom control'],
      ['userType', 'Guest vs Member classification', 'Elevates partner-compromise check for guests'],
      ['ipAddress / ASN', 'Network attempting cross-tenant jump', 'VPS/proxy IP separates attackers from partner offices']
    ],
    comparisonTitle: 'Misconfigured Federation vs. Compromised B2B Guest (AADSTS50158)',
    comparisonHeaders: ['Factor', 'IdP Claim Misconfiguration', 'Unauthorized Guest Pivot'],
    comparisonRows: [
      ['Affected Population', 'Many internal users or whole partner domain', 'Single guest account hitting sensitive library'],
      ['Origin IP', 'Known employee or partner office egress', 'Unfamiliar hosting VPS or foreign proxy ASN'],
      ['Triggering Policy', 'Missing IdP MFA claim (authnmethodsreferences)', 'Cross-tenant trust block or Terms of Use gate'],
      ['Resolution', 'Fix SAML/OIDC MFA claim mapping', 'Block guest, audit SharePoint, alert partner SOC']
    ],
    jsonTitle: 'Entra ID AADSTS50158 External Security Challenge JSON',
    jsonSample: '{\n  "id": "signin-50158-s19",\n  "createdDateTime": "2026-12-15T19:14:28Z",\n  "userPrincipalName": "partner.ext_vendor.invalid#EXT#@contoso-demo.invalid",\n  "userType": "Guest",\n  "crossTenantAccessType": "b2bCollaboration",\n  "appDisplayName": "Office 365 SharePoint Online",\n  "ipAddress": "192.0.2.230",\n  "conditionalAccessStatus": "failure",\n  "riskLevelDuringSignIn": "medium",\n  "status": {\n    "errorCode": 50158,\n    "failureReason": "External security challenge not satisfied. User will be redirected to another page or authentication provider to satisfy additional authentication challenges."\n  }\n}',
    jsonWalkthrough: [
      'The combination of userType = Guest, crossTenantAccessType = b2bCollaboration, and an unfamiliar IP hitting SharePoint confirms the external challenge halted a cross-tenant entry attempt.'
    ],
    commandTitle: 'KQL Hunt for Risky B2B Guest AADSTS50158 Blocks',
    commandSample: '// Group AADSTS50158 failures across external guest tenants\nSigninLogs\n| where TimeGenerated > ago(14d) and ResultType == "50158"\n| summarize Hits=count(), DistinctUsers=dcount(UserPrincipalName), IPs=make_set(IPAddress, 5) by HomeTenantId, UserType, AppDisplayName\n| order by Hits desc',
    commandOutputTitle: 'Sample KQL Cross-Tenant 50158 Summary',
    commandOutputSample: 'HomeTenantId                         UserType AppDisplayName                 Hits DistinctUsers IPs\n------------                         -------- --------------                 ---- ------------- ---\n11111111-2222-3333-4444-555555555555 Guest    Office 365 SharePoint Online   5    1             ["192.0.2.230"]',
    triageSteps: [
      'Load Entra Sign-In JSON into AuditVane and inspect AV-006 events tagged Guest or b2bCollaboration.',
      'Check appliedConditionalAccessPolicies to verify whether Terms of Use, custom control, or cross-tenant MFA trust rejected the request.',
      'Contact the partner organization’s security team if a single external guest shows foreign VPS IPs.',
      'Audit SharePoint anonymous links and recent guest downloads (AV-010) for the affected site.'
    ],
    verificationChecklist: [
      'Confirmed external partner tenant MFA claim trust is intentional and audited.',
      'Verified compromised guest accounts were disabled or removed from sensitive SharePoint groups.',
      'Checked zero successful errorCode 0 logins occurred from the same external IP.'
    ],
    pitfalls: [
      'Remember that AADSTS50158 can appear transiently during normal browser redirects to external Terms of Use or Duo custom controls—verify whether the same correlationId succeeded seconds later.',
      'Legacy custom controls are deprecated in favor of Entra External Authentication Methods (EAM); confirm migration status when triaging recurring errors.'
    ],
    faqs: [
      { q: 'What triggers AADSTS50158 most often in B2B collaboration?', a: 'Missing cross-tenant MFA trust, unaccepted Terms of Use, or a partner tenant failing to pass a satisfied MFA claim during guest SharePoint/Teams access.' },
      { q: 'Does AADSTS50158 always indicate a cyberattack?', a: 'No. Third-party IdP outages or unaccepted Terms of Use screens emit 50158 routinely; focus triage on single-guest anomalies from foreign IPs.' },
      { q: 'How do I correlate AADSTS50158 with partner risk?', a: 'Inspect HomeTenantId and CrossTenantAccessType inside Sign-In JSON to isolate which external organization originated the blocked guest.' }
    ],
    relatedSlugs: [
      'crosstenantaccesstype-b2b-sign-in-forensics',
      'aadsts50020-external-guest-tenant-error-logs',
      'aadsts530032-security-policy-block-entra-logs'
    ]
  },
  {
    slug: 'aadsts50173-revoked-token-post-password-reset',
    layoutVariant: 'hunting',
    seoTitle: 'AADSTS50173 Revoked Token Log Hunting',
    title: 'AADSTS50173 Hunting: Detecting Revoked Grants After Password Resets in Entra',
    description: 'Hunt AADSTS50173 revoked refresh-token errors in Entra ID non-interactive logs to confirm IR resets killed AiTM sessions and track attacker retries.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50173 token revoked',
    mitreId: 'T1550',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'AADSTS50173 (FreshTokenNeeded) indicates a presented OAuth refresh token or grant expired because it was revoked—typically after a password reset, password change, or administrator running Revoke-MgUserSignInSession. In threat hunting, non-interactive AADSTS50173 bursts from external IPs confirm containment worked while exposing live attacker tooling still holding stolen AiTM tokens.',
    intro: [
      'Unlike browser cookie errors that pop up in interactive Sign-In logs, stolen OAuth refresh tokens replay silently inside Microsoft Entra ID’s non-interactive token stream. The moment an incident responder revokes sessions or rotates the victim’s password, those background token-exchange calls fail with status.errorCode 50173.',
      'Monitoring AADSTS50173 closes the loop on incident containment. Instead of merely hoping an AiTM threat actor lost access, analysts can observe the exact minute their refresh-token loop slammed into the 50173 wall—and harvest the attacker’s replay IP, User-Agent, and targeted appId as fresh IOCs.'
    ],
    deepDive: [
      'Be aware that AADSTS50173 lives predominantly inside AADNonInteractiveUserSignInLogs rather than standard interactive SigninLogs. Analysts exporting only interactive JSON from the portal default view will miss almost every post-reset attacker retry.',
      'Pay special attention to the appId and originalTransferMethod fields on 50173 events: seeing FOCI family clients (like Microsoft Office or Teams) or Azure CLI / Graph PowerShell refresh tokens hit 50173 exposes exactly which client scope the attacker captured—even if the user only clicked a web link.'
    ],
    scenario: 'After revoking sessions on a compromised HR director (hr.dir@contoso-demo.invalid) at 09:00 UTC, non-interactive logs show 22 AADSTS50173 failures over the next four hours from 203.0.113.214 targeting Microsoft Graph via originalTransferMethod = deviceCodeFlow and userAgent = Go-http-client/2.0. Importing both files into AuditVane illuminates AV-003 and AV-006, verifying the rogue device-code token died while exposing a previously unknown Go-based C2 poller.',
    fieldTable: [
      ['status.errorCode = 50173', 'OAuth grant/refresh token revoked', 'Proves stolen token killed by reset/revocation'],
      ['isInteractive = false', 'Background token-exchange call', 'Predominantly inside non-interactive log stream'],
      ['incomingTokenType = refreshToken', 'Stolen refresh artifact presented', 'Confirms post-compromise persistence tooling'],
      ['originalTransferMethod', 'How grant originated (deviceCodeFlow, etc.)', 'Exposes phishing vector used to mint token'],
      ['userAgent', 'Replay tooling HTTP client string', 'Go-http-client or axios marks automated poller'],
      ['ipAddress / ASN', 'Network running refresh-token loop', 'Immediate IOC for tenant-wide sweep']
    ],
    comparisonTitle: 'Normal Post-Reset 50173 vs. Active Attacker Token Poller',
    comparisonHeaders: ['Indicator', 'Managed User App Refresh', 'Stolen Refresh-Token Poller'],
    comparisonRows: [
      ['Log Stream & Client', 'Outlook/Teams desktop on Windows/macOS', 'Go-http-client, python-requests, or Linux VM'],
      ['Volume & Cadence', '1–2 hits until user signs in interactively', 'Dozens of regular polls every 5–30 minutes'],
      ['Origin IP', 'Matches employee laptop egress IP', 'Hosting VPS or proxy unrelated to employee'],
      ['Transfer Method', 'Standard browser/PRT auth', 'deviceCodeFlow or unmanaged FOCI client ID']
    ],
    jsonTitle: 'Entra ID AADSTS50173 Non-Interactive Revoked Token JSON',
    jsonSample: '{\n  "id": "signin-50173-t20",\n  "createdDateTime": "2026-12-15T11:30:12Z",\n  "userPrincipalName": "hr.dir@contoso-demo.invalid",\n  "appDisplayName": "Microsoft Graph Command Line Tools",\n  "ipAddress": "203.0.113.214",\n  "isInteractive": false,\n  "incomingTokenType": "refreshToken",\n  "originalTransferMethod": "deviceCodeFlow",\n  "userAgent": "Go-http-client/2.0",\n  "conditionalAccessStatus": "notApplied",\n  "riskLevelDuringSignIn": "high",\n  "status": {\n    "errorCode": 50173,\n    "failureReason": "The provided grant has expired due to it being revoked, a fresh auth token is needed.",\n    "additionalDetails": "The user might have changed or reset their password."\n  }\n}',
    jsonWalkthrough: [
      'Everything about the attacker’s persistence mechanism survived inside the 50173 denial record: deviceCodeFlow acquisition, Graph CLI target, and a Go-http-client/2.0 replay loop on 203.0.113.214.'
    ],
    commandTitle: 'KQL Query Hunting Post-Reset Attacker Poll Loops (AADSTS50173)',
    commandSample: '// Catch non-interactive revoked refresh tokens polling from foreign/scripted clients\nAADNonInteractiveUserSignInLogs\n| where TimeGenerated > ago(7d) and ResultType == "50173"\n| summarize PollCount=count(), FirstSeen=min(TimeGenerated), LastSeen=max(TimeGenerated), Apps=make_set(AppDisplayName, 5) by UserPrincipalName, IPAddress, UserAgent, OriginalTransferMethod\n| where PollCount >= 5 or OriginalTransferMethod == "deviceCodeFlow"\n| order by PollCount desc',
    commandOutputTitle: 'Sample KQL Revoked-Token Poller Output',
    commandOutputSample: 'UserPrincipalName           IPAddress       UserAgent         OriginalTransferMethod PollCount\n-----------------           ---------       ---------         ---------------------- ---------\nhr.dir@contoso-demo.invalid 203.0.113.214   Go-http-client/2.0 deviceCodeFlow         22',
    triageSteps: [
      'Export both SigninLogs and AADNonInteractiveUserSignInLogs JSON and merge them inside AuditVane.',
      'Filter for AADSTS50173 after incident reset timestamps to verify zero attacker logins succeeded afterward.',
      'Pivot on every anomalous IP and originalTransferMethod across all other tenant users.',
      'Clear stale caches on legitimate employee devices only if they remain stuck looping 50173 after signing back in.'
    ],
    verificationChecklist: [
      'Confirmed non-interactive logs were included in post-incident verification.',
      'Verified attacker IP hit zero errorCode 0 results across all users post-reset.',
      'Blocked Device Code Flow via Conditional Access if unauthorized transfer method appeared.'
    ],
    pitfalls: [
      'Querying only interactive SigninLogs creates a blind spot for AADSTS50173; always inspect AADNonInteractiveUserSignInLogs when verifying containment.',
      'Changing a password does not revoke independent OAuth app permissions consented earlier—audit Enterprise Apps (AV-005) separately.'
    ],
    faqs: [
      { q: 'Why do I see AADSTS50173 right after a password reset?', a: 'Resetting a password invalidates prior refresh tokens. Any app or attacker trying to trade an old refresh token receives 50173 until fresh authentication occurs.' },
      { q: 'Does AADSTS50173 appear in interactive or non-interactive logs?', a: 'Predominantly in AADNonInteractiveUserSignInLogs because background refresh-token exchanges occur silently without browser prompts.' },
      { q: 'Can Revoke-MgUserSignInSession trigger AADSTS50173 without resetting the password?', a: 'Yes—running Revoke-MgUserSignInSession updates the user’s sign-in session validity timestamp, forcing older refresh tokens to fail with 50173.' }
    ],
    relatedSlugs: [
      'aadsts50133-session-revoked-token-forensics',
      'aadsts700082-expired-refresh-token-entra-logs',
      'originaltransfermethod-device-code-qr-logs'
    ]
  }
];

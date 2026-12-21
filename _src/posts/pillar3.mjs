export const PILLAR_3_POSTS = [
  {
    slug: 'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
    layoutVariant: 'playbook',
    title: 'How to Detect AiTM & Evilginx Phishing in Microsoft Entra ID Sign-In Logs',
    description: 'Spot Adversary-in-the-Middle (AiTM) reverse-proxy phishing and stolen MFA session cookie replay in Entra ID Sign-In JSON exports and Purview logs.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'detect AiTM Evilginx Entra ID logs',
    mitreId: 'T1557 / T1550.004',
    readTime: '12 min read',
    published: '2026-11-18',
    updated: '2026-12-05',
    directAnswer: 'Adversary-in-the-Middle phishing kits (Evilginx, Tycoon 2FA, NakedPages) sit between the victim and Microsoft login pages, capturing valid session cookies even after MFA passes. In Entra ID Sign-In logs, spot AiTM compromises via anomalous proxy/hosting ASNs, scripted user-agents (axios, python-requests), a sudden IP hop sharing the same SessionId, and immediate My Sign-Ins MFA registrations.',
    intro: [
      'Traditional push-notification and SMS Multi-Factor Authentication no longer stop modern Microsoft 365 credential phishing. Today’s dominant phishing-as-a-service toolkits—such as Evilginx, Tycoon 2FA, and Dadsec—act as live reverse proxies that relay the employee’s password and MFA prompt directly to login.microsoftonline.com in real time.',
      'The moment the employee approves the Authenticator push or enters their 6-digit TOTP code, Microsoft issues valid `ESTSAUTH` and `ESTSAUTHPERSISTENT` session cookies back through the phishing server. The attacker saves those cookies and replays them directly into Outlook on the Web or My Sign-Ins without ever needing another MFA prompt.'
    ],
    deepDive: [
      'Because the victim genuinely approved MFA during the reverse-proxy login, `conditionalAccessStatus` frequently reports `success` and `status.errorCode` reports `0`. That fools analysts who only hunt failed logins. Instead, detecting AiTM requires inspecting the surrounding behavioral telemetry across Entra Sign-Ins and Entra Directory Audits.',
      'Look for three high-confidence indicators together: first, an unfamiliar hosting or residential proxy IP (`ipAddress` / `autonomousSystemNumber`) running an unmanaged browser or scripted `userAgent` (`python-requests`, `axios`, `HeadlessChrome`); second, an immediate hit to `My Sign-Ins` (`19db3b61-4251-459f-a8c5-222813d625a7` or `appDisplayName = My Sign-Ins`) followed by `User registered security info`; and third, identical `sessionId` GUIDs spanning two completely different locations or client browsers.'
    ],
    scenario: [
      'At 14:02 UTC, an HR Lead signs in normally from Austin, TX (`203.0.113.77`) using Edge on a compliant corporate Windows device. Seven minutes later, the HR Lead clicks a fake DocuSign link hosted behind Cloudflare Workers and completes MFA on an Evilginx proxy in Frankfurt (`194.26.135.210`).',
      'At 14:09 UTC, Entra logs an initial MFA challenge (`errorCode 50074`, `riskLevelDuringSignIn = high`) from `python-requests/2.32.3` in Frankfurt, followed at 14:11 UTC by a successful `errorCode 0` sign-in to `My Sign-Ins`, at 14:12 UTC by `User registered security info` (Authenticator App - Pixel 8), and at 14:15 UTC by an illicit OAuth app consent. Loading the Entra JSON into AuditVane lights up rules `AV-003`, `AV-004`, `AV-005`, `AV-006`, and `AV-009` simultaneously.'
    ],
    fieldTable: [
      ['ipAddress / ASN', 'VPS hosting or residential proxy exit node', 'Mismatches victim’s corporate egress or home ISP'],
      ['userAgent', 'python-requests, axios, HeadlessChrome, Edge/18', 'AiTM cookie-replay automation fingerprint (AV-003)'],
      ['appDisplayName = My Sign-Ins', 'Account security-info portal opened', 'Immediately precedes rogue MFA registration (AV-004)'],
      ['riskLevelDuringSignIn = high', 'Identity Protection anomaly score', 'Often triggers anonymizedIPAddress / unfamiliarFeatures'],
      ['deviceDetail.isCompliant = false', 'Unmanaged Linux/Windows browser context', 'Shows gap where compliant device was not required'],
      ['sessionId across 2+ countries', 'Same Entra sessionId reused on foreign IP', 'Smoking-gun proof of cookie/token replay']
    ],
    comparisonTitle: 'Standard MFA Phish Failure vs. Successful AiTM Reverse-Proxy Takeover',
    comparisonHeaders: ['Telemetry Field', 'Traditional Credential Phishing (Stopped by MFA)', 'Successful AiTM Reverse Proxy (Evilginx / Tycoon)'],
    comparisonRows: [
      ['status.errorCode', '50074 / 50076 (stalled at MFA)', '0 (Success) after victim completes MFA on proxy'],
      ['conditionalAccessStatus', 'failure (if MFA unsatisfied)', 'success (unless FIDO2 or compliant device enforced)'],
      ['Post-Login Target', 'None (blocked)', 'My Sign-Ins + OAuth consent + Exchange OWA'],
      ['UserAgent / Device', 'Attacker script hits MFA wall', 'Unmanaged browser or python-requests/axios replay']
    ],
    jsonTitle: 'AiTM Replay Sign-In Record in Entra ID JSON',
    jsonSample: '{\n  "id": "signin-9003",\n  "createdDateTime": "2026-12-02T14:11:18Z",\n  "userPrincipalName": "hr.lead@contoso-demo.invalid",\n  "appDisplayName": "My Sign-Ins",\n  "resourceDisplayName": "Microsoft Graph",\n  "ipAddress": "194.26.135.210",\n  "clientAppUsed": "Browser",\n  "userAgent": "python-requests/2.32.3",\n  "conditionalAccessStatus": "success",\n  "riskLevelDuringSignIn": "high",\n  "location": { "city": "Frankfurt", "countryOrRegion": "DE" },\n  "status": { "errorCode": 0 }\n}',
    jsonWalkthrough: [
      'Notice the deceptive trap here: conditionalAccessStatus is "success" and errorCode is 0—yet userAgent ("python-requests/2.32.3"), appDisplayName ("My Sign-Ins"), and riskLevelDuringSignIn ("high") from Frankfurt expose a clear AiTM session replay.'
    ],
    commandTitle: 'Export Entra Sign-In JSON for AuditVane & KQL AiTM Hunt',
    commandSample: '# Export Entra Sign-In JSON locally for AuditVane:\nConnect-MgGraph -Scopes "AuditLog.Read.All"\n$signins = Get-MgAuditLogSignIn -Filter "userPrincipalName eq \'hr.lead@domain.com\'" -Top 500\n@{ value = $signins } | ConvertTo-Json -Depth 10 | Out-File .\\Entra_SignIns.json -Encoding utf8\n\n// Sentinel KQL AiTM Hunt:\nSigninLogs | where TimeGenerated > ago(7d) and (RiskLevelDuringSignIn == "high" or AppDisplayName == "My Sign-Ins")\n| join kind=inner (AuditLogs | where OperationName has "security info") on CorrelationId',
    commandOutputTitle: 'Sample KQL AiTM Detection Hit',
    commandOutputSample: 'TimeGenerated        UserPrincipalName             IPAddress       AppDisplayName RiskLevelDuringSignIn\n-------------        -----------------             ---------       -------------- ---------------------\n2026-12-02T14:11:18Z hr.lead@contoso-demo.invalid  194.26.135.210  My Sign-Ins    high',
    triageSteps: [
      'Export both Interactive and Non-Interactive Entra Sign-In JSON + Entra Directory Audit JSON + Purview UAL CSV immediately.',
      'Drop all files into AuditVane to surface AV-003 (scripted user-agents), AV-004 (MFA changes), AV-006 (risky sign-ins), and AV-009 (geo-velocity).',
      'Reset credentials and execute Revoke-MgUserSignInSession immediately to kill the stolen AiTM refresh token.',
      'Inspect Get-MgUserAuthenticationMethod and delete any newly enrolled Authenticator app, phone number, or passkey.',
      'Inspect Purview UAL for downstream Exchange inbox rules (AV-001), MailItemsAccessed (AV-007), and OAuth consents (AV-005).',
      'Protect executives and admins permanently by enforcing Phishing-Resistant MFA (FIDO2 passkeys or Windows Hello for Business) via Conditional Access Authentication Strengths.'
    ],
    verificationChecklist: [
      'Stolen AiTM sessions terminated via Revoke-MgUserSignInSession.',
      'All newly added MFA methods and OAuth consents verified and removed.',
      'FIDO2 / Compliant Device Conditional Access enforced to stop future AiTM cookie capture.'
    ],
    pitfalls: [
      'Never assume `conditionalAccessStatus == "success"` means the sign-in was legitimate! Conditional Access only measures whether your configured policies were satisfied—not whether the authentication happened through an attacker’s reverse proxy.',
      'Also watch out for delayed Identity Protection risk verdicts: `riskLevelDuringSignIn` can read `none` in real time while `riskLevelAggregated` updates to `high` minutes later once token replay signals correlate.'
    ],
    faqs: [
      { q: 'Why does MFA show Satisfied during an Evilginx AiTM attack?', a: 'Because the victim completed a real MFA prompt on their phone while their browser session was transparently proxied through the attacker’s AiTM server.' },
      { q: 'Does Entra Conditional Access block AiTM phishing automatically?', a: 'Standard push/TOTP MFA does NOT stop AiTM. Only Phishing-Resistant MFA (FIDO2 / Passkeys / Windows Hello for Business) or compliant-device / Token Protection policies cryptographically bind the login to the real Microsoft origin.' },
      { q: 'How does AuditVane detect AiTM compromises?', a: 'AuditVane correlates scripted user-agents (AV-003), rogue security-info changes (AV-004), CA/risk flags (AV-006), and multi-country IP hops (AV-009) across merged Entra and Purview files.' },
      { q: 'Can attackers replay AiTM cookies days later?', a: 'Yes, persistent ESTSAUTHPERSISTENT cookies and refresh tokens survive until expiration or explicit revocation via Revoke-MgUserSignInSession.' }
    ],
    relatedSlugs: [
      'spotting-suspicious-user-agents-python-axios-curl-in-entra-logs',
      'investigating-unauthorized-mfa-registration-security-info-changes',
      'primary-refresh-token-prt-and-session-cookie-replay-indicators'
    ]
  },
  {
    slug: 'entra-id-sign-in-error-codes-50126-50074-50076-53003-cheat-sheet',
    layoutVariant: 'reference',
    title: 'Entra ID Sign-In Error Codes Cheat Sheet: 50126, 50074, 50076, 53003 & More',
    description: 'Decode common Microsoft Entra ID sign-in status.errorCode numbers in DFIR investigations to separate failed password sprays from MFA stalls and CA blocks.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'Entra ID sign-in error codes 50074 50076 53003',
    mitreId: 'T1110 / T1078',
    readTime: '10 min read',
    published: '2026-11-19',
    updated: '2026-12-05',
    directAnswer: 'In Microsoft Entra ID Sign-In logs, errorCode 0 means authentication succeeded, 50126 means invalid username or password, 50074 and 50076 mean the password was VALID and Entra prompted for MFA (confirming password compromise if from an attacker IP!), 50053 means Smart Lockout, and 53003 means Conditional Access blocked the login.',
    intro: [
      'Every Microsoft Entra ID Sign-In log carries a numeric `status.errorCode` inside raw JSON (shown as ResultType in Sentinel). One of the deadliest misinterpretations in SOC triage is dismissing errors 50074, 50076, and 53003 as harmless "blocked logins" without resetting the targeted user’s password.',
      'Why? Because Entra ID evaluates username + password FIRST. When an external attacker IP hits 50074, 50076, or 53003, it proves the adversary already possesses the employee’s correct password and only got stopped at the MFA or Conditional Access gate.'
    ],
    deepDive: [
      'Understanding the exact sequence of Entra error codes lets an analyst reconstruct an attack frame by frame: a spray begins with waves of `50126` (bad password), flips to `50074` or `50076` on the exact account whose password was guessed or phished, triggers `50053` if Smart Lockout kicks in, or terminates at `53003` when a Conditional Access location or device policy blocks the session.',
      'AuditVane automatically translates all major Entra `status.errorCode` values inline inside the Status column and highlights `50126`, `50074`, `50076`, and `53003` anomalies under rule `AV-006`.'
    ],
    scenario: [
      'During a Monday morning password-spray review, a SIEM dashboard lists 1,200 failed logins from a residential proxy subnet. Nearly 1,195 rows show `50126` (Invalid password)—yet three rows on `controller@company.com` show `50074` (MFA required) and one row shows `53003` (Blocked by Conditional Access).',
      'Filtering Entra JSON in AuditVane isolates those `50074`/`53003` hits immediately under `AV-006`. Even though MFA and CA blocked token issuance (`errorCode != 0`), the responder resets the controller’s password immediately before the attacker tries credential-stuffing other SaaS apps or spamming MFA push fatigue.'
    ],
    comparisonTitle: 'Complete Entra ID Sign-In Error Code DFIR Reference Table',
    comparisonHeaders: ['Error Code', 'Official Meaning', 'Password Status & Required SOC Action'],
    comparisonRows: [
      ['0', 'Success — Token issued', 'Password + MFA passed. Verify IP, UserAgent, and session activity immediately.'],
      ['50126', 'Invalid username or password', 'Password failed. High volume across multiple users indicates password spraying.'],
      ['50074', 'Strong Authentication (MFA) required', 'PASSWORD VALID! Reset password immediately if originating from unfamiliar IP.'],
      ['50076', 'MFA required due to location/risk policy', 'PASSWORD VALID! Conditional Access demanded MFA step-up due to risk/location.'],
      ['50079', 'User must register security info', 'PASSWORD VALID! Urgent risk of attacker completing onboarding & claiming MFA!'],
      ['50053', 'Sign-in blocked by Smart Lockout', 'Brute force / repeated bad guesses locked account temporarily.'],
      ['53003 / 530032', 'Blocked by Conditional Access', 'Password or valid cookie hit a CA block (geo/device). Reset password & audit session!'],
      ['70043 / 700082', 'Token failed CA sign-in frequency / expired', 'Often indicates an attacker replaying an expired or revoked stolen token.']
    ],
    fieldTable: [
      ['status.errorCode', 'Numeric Entra authentication result code', '50074/50076/53003 from foreign IP = valid password!'],
      ['status.failureReason', 'Human-readable Entra error summary', 'Explains exact step where auth halted'],
      ['status.additionalDetails', 'Extra diagnostic context (e.g., MFA timeout)', 'Reveals MFA denial vs. abandoned prompt'],
      ['conditionalAccessStatus', 'Overall CA verdict (success/failure/notApplied)', 'Correlates directly with 53003 blocks'],
      ['authenticationDetails[]', 'Step-by-step auth methods tried', 'Shows exact moment Password succeeded before MFA failed'],
      ['ipAddress / riskLevel', 'Network origin and Identity Protection score', 'Separates legitimate employee typos from external attacks']
    ],
    jsonTitle: 'Entra 50074 MFA Challenge Event Proving Valid Password Compromise',
    jsonSample: '{\n  "id": "signin-9002",\n  "createdDateTime": "2026-12-02T14:09:44Z",\n  "userPrincipalName": "hr.lead@contoso-demo.invalid",\n  "ipAddress": "194.26.135.210",\n  "userAgent": "python-requests/2.32.3",\n  "conditionalAccessStatus": "failure",\n  "riskLevelDuringSignIn": "high",\n  "status": {\n    "errorCode": 50074,\n    "failureReason": "Strong Authentication is required."\n  }\n}',
    jsonWalkthrough: [
      'This single JSON event tells an entire story: python-requests/2.32.3 from Frankfurt supplied the correct password for hr.lead@contoso-demo.invalid, causing Entra to fail only at 50074 (MFA prompt)—followed two minutes later by errorCode 0 once the victim completed MFA on the phishing kit.'
    ],
    commandTitle: 'KQL & PowerShell Hunt for Password-Compromised Accounts Stopped at MFA/CA',
    commandSample: '// Sentinel KQL: catch valid-password hits stopped at MFA or CA:\nSigninLogs\n| where ResultType in ("50074", "50076", "50079", "53003")\n| summarize Hits=count(), DistinctIPs=dcount(IPAddress), IPs=make_set(IPAddress) by UserPrincipalName, ResultType\n| order by Hits desc\n\n# PowerShell Graph check for 50074/53003:\nGet-MgAuditLogSignIn -Filter "status/errorCode eq 50074 or status/errorCode eq 53003" -Top 200 |\n  Select-Object CreatedDateTime, UserPrincipalName, IpAddress, @{N="Err";E={$_.Status.ErrorCode}}',
    commandOutputTitle: 'Sample KQL Password-Compromise Triage Table',
    commandOutputSample: 'UserPrincipalName             ResultType Hits DistinctIPs IPs\n-----------------             ---------- ---- ----------- ---\ncontroller@contoso.invalid    50074      4    2           ["194.26.135.210","45.155.205.19"]\nap.clerk@contoso.invalid      53003      7    1           ["185.220.101.45"]',
    triageSteps: [
      'Drop Entra Sign-In JSON exports into AuditVane and review AV-006 findings across all non-zero error codes.',
      'Separate `50126` (bad password noise) from `50074`, `50076`, `50079`, and `53003` (valid password or valid token hit MFA/CA!).',
      'Inspect `50079` hits immediately—an account without MFA enrolled yet lets an attacker hijack MFA onboarding completely.',
      'Reset passwords immediately for any employee whose account triggered `50074`/`50076`/`53003` from untrusted external IPs—even if `errorCode 0` never happened.',
      'Check whether `errorCode 0` followed within 1–5 minutes from the same IP or ASN (indicating MFA fatigue or AiTM bypass).'
    ],
    verificationChecklist: [
      'All accounts generating 50074, 50076, 50079, or 53003 from foreign IPs received mandatory password resets.',
      'Unenrolled accounts hitting 50079 protected by Temporary Access Pass / Conditional Access registration locks.',
      'Confirmed zero subsequent errorCode 0 logins from flagged spray IPs.'
    ],
    pitfalls: [
      'Employees switching browsers, clearing cookies, or signing into a new app legitimately emit `50074` every day before tapping Approve on Microsoft Authenticator. Never auto-lock users on a single `50074` without evaluating IP/ASN, UserAgent, and whether `errorCode 0` came from the employee’s usual city.',
      'Beware `50079`: if a new hire account was provisioned without pre-enrolling MFA or restricting security-info registration, an attacker holding their temporary password can register their own phone at the `50079` prompt!'
    ],
    faqs: [
      { q: 'Does Error 50074 mean the attacker bypassed MFA?', a: 'No—50074 means Entra paused authentication and demanded MFA. However, reaching 50074 proves the supplied password was correct, so you must reset it if the IP is malicious.' },
      { q: 'What is the difference between 50074 and 50076?', a: '50074 means MFA was required generally for that session, while 50076 specifically means a Conditional Access policy (e.g., location/risk change) demanded MFA.' },
      { q: 'Why is 50079 especially dangerous?', a: '50079 means the account has NO MFA registered yet and is prompting the current visitor to register one—if that visitor is an attacker, they can claim MFA ownership.' },
      { q: 'Does AuditVane decode error codes automatically?', a: 'Yes! AuditVane translates Entra error codes inline inside the Status column and highlights 50126, 50074, 50076, and 53003 under rule AV-006.' }
    ],
    relatedSlugs: [
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'conditional-access-status-failure-success-notapplied-forensic-guide',
      'interactive-vs-non-interactive-entra-sign-in-logs-in-investigations'
    ]
  },
  {
    slug: 'interactive-vs-non-interactive-entra-sign-in-logs-in-investigations',
    layoutVariant: 'walkthrough',
    title: 'Interactive vs. Non-Interactive Entra ID Sign-In Logs in Breach Investigations',
    description: 'Understand why attackers vanish from standard Entra Interactive Sign-In views and how Non-Interactive token refreshes reveal ongoing cookie replay.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'interactive vs non-interactive Entra sign-in logs',
    mitreId: 'T1550.001 / T1528',
    readTime: '10 min read',
    published: '2026-11-20',
    updated: '2026-12-05',
    directAnswer: 'Entra Interactive Sign-In logs record moments when a user actively enters a password or completes MFA, whereas Non-Interactive Sign-In logs capture silent OAuth refresh-token renewals by apps, scripts, and stolen AiTM sessions. Checking only Interactive logs often hides weeks of silent attacker mailbox access after an initial cookie replay.',
    intro: [
      'One of the sharpest investigative traps in Microsoft Entra ID happens when a SOC analyst opens Entra ID -> Monitoring & health -> Sign-in logs, filters by the suspected employee over the past 7 days, sees only clean corporate office logins on the default Interactive tab, and closes the incident as a false positive.',
      'Meanwhile, on the very next tab over—"User sign-ins (non-interactive)"—the attacker’s stolen refresh token is quietly minting fresh Exchange Online and Microsoft Graph access tokens every 60 minutes from a foreign VPS.'
    ],
    deepDive: [
      'Whenever an OAuth client (Outlook, Teams, a browser with ESTSAUTHPERSISTENT, or an attacker script holding a stolen refresh token) trades an existing refresh token for a new short-lived access token, Entra ID logs that event exclusively in Non-Interactive User Sign-Ins (`isInteractive: false` in JSON, `AADNonInteractiveUserSignInLogs` in Sentinel).',
      'Because Interactive sign-ins only happen when refresh tokens expire or Conditional Access forces re-authentication, an attacker who hijacked a long-lived session on Day 1 can operate for weeks entirely inside Non-Interactive telemetry—leaving zero Interactive footprint.'
    ],
    scenario: [
      'Two weeks after a phishing campaign hit a sales organization, one rep’s account sends fraudulent invoices. Checking Interactive Sign-Ins over the past 7 days shows zero anomalies—the initial AiTM phishing happened 16 days prior.',
      'When the DFIR responder exports both Interactive AND Non-Interactive Sign-In JSON via Microsoft Graph and drops them together into AuditVane, `isInteractive: false` rows immediately reveal silent hourly token refreshes from `194.26.135.210` (`axios/1.7.7`) running uninterrupted for 16 straight days.'
    ],
    fieldTable: [
      ['isInteractive = true (SigninLogs)', 'User actively typed password, FIDO2, or MFA prompt', 'Captures initial breach, AiTM lure & password sprays'],
      ['isInteractive = false (Non-Interactive)', 'Silent refresh token exchanged for access token', 'Reveals multi-day/week dwell time & cookie replay'],
      ['Service Principal Sign-Ins', 'Daemon app-only secret/certificate auth', 'Tracks compromised Enterprise Apps & Automation'],
      ['Managed Identity Sign-Ins', 'Azure VM/Function identity token fetches', 'Detects cloud VM pivot & lateral movement'],
      ['sessionId across both tabs', 'Shared session GUID linking Interactive -> Non-Interactive', 'Traces silent refreshes back to exact origin login'],
      ['status.errorCode = 70043 / 700082', 'Token rejected due to CA frequency or revocation', 'Shows attacker retrying a killed stolen token']
    ],
    comparisonTitle: 'Entra ID Sign-In Log Streams Compared',
    comparisonHeaders: ['Entra Sign-In Stream', 'Portal Tab / Sentinel Table', 'Why You Must Export It'],
    comparisonRows: [
      ['Interactive User Sign-Ins', 'User sign-ins (interactive) / SigninLogs', 'Shows initial login, MFA prompt & phishing capture'],
      ['Non-Interactive User Sign-Ins', 'User sign-ins (non-interactive) / AADNonInteractiveUserSignInLogs', 'Proves ongoing stolen cookie / refresh token reuse'],
      ['Service Principal Sign-Ins', 'Service principal sign-ins / AADServicePrincipalSignInLogs', 'Catches rogue OAuth app secret usage (AV-005)'],
      ['Managed Identity Sign-Ins', 'Managed identities / AADManagedIdentitySignInLogs', 'Catches Azure compute resource token abuse']
    ],
    jsonTitle: 'Non-Interactive Token Refresh JSON Record from Stolen AiTM Session',
    jsonSample: '{\n  "id": "nonint-7741",\n  "isInteractive": false,\n  "createdDateTime": "2026-12-08T03:40:12Z",\n  "userPrincipalName": "hr.lead@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "resourceDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "194.26.135.210",\n  "userAgent": "axios/1.7.7",\n  "sessionId": "d91c4e12-8b30-4f88-a2b1-901234abcdef",\n  "status": { "errorCode": 0 }\n}',
    jsonWalkthrough: [
      'Notice `"isInteractive": false` and the 03:40 AM timestamp days after the original login—showing silent refresh-token renewal by `axios/1.7.7` reusing the same `sessionId`.'
    ],
    commandTitle: 'Export Both Interactive & Non-Interactive Entra Sign-Ins via Microsoft Graph',
    commandSample: 'Connect-MgGraph -Scopes "AuditLog.Read.All"\n$upn = "hr.lead@domain.com"\n$allSignIns = Get-MgAuditLogSignIn -Filter "userPrincipalName eq \'$upn\' and (signInEventTypes/any(t: t eq \'interactiveUser\') or signInEventTypes/any(t: t eq \'nonInteractiveUser\'))" -Top 1000\n@{ value = $allSignIns } | ConvertTo-Json -Depth 10 | Out-File .\\Entra_Interactive_Plus_NonInteractive.json -Encoding utf8',
    commandOutputTitle: 'Sample Graph Query Breakdown',
    commandOutputSample: 'Interactive records exported:     42\nNon-Interactive records exported: 618\nCombined Entra JSON ready for AuditVane multi-rule triage.',
    triageSteps: [
      'Never rely solely on the default Interactive Sign-ins blade when investigating suspected breaches.',
      'Use Microsoft Graph `Get-MgAuditLogSignIn` (filtering for both `interactiveUser` and `nonInteractiveUser`) or download both tabs in Entra Portal.',
      'Load all exported JSON files together into AuditVane so `AV-003`, `AV-006`, and `AV-009` evaluate Non-Interactive refreshes automatically.',
      'Check `isInteractive: false` rows in the Event Inspector and pivot on `sessionId` back to the original interactive login.',
      'Configure Azure Monitor Diagnostic Settings to archive `NonInteractiveUserSignInLogs` alongside `SigninLogs` into Sentinel or Storage.'
    ],
    verificationChecklist: [
      'Both Interactive and Non-Interactive sign-in tabs exported for the full 30-day Entra window.',
      'Every suspicious Non-Interactive IP correlated by sessionId.',
      'Zero active Non-Interactive errorCode 0 refreshes after Revoke-MgUserSignInSession.'
    ],
    pitfalls: [
      'Remember that in Microsoft Graph v1.0, calling `Get-MgAuditLogSignIn` without explicitly filtering `signInEventTypes` returns Interactive sign-ins ONLY! Always include `nonInteractiveUser` in your `$filter` string.',
      'Because Outlook and Teams refresh tokens constantly in the background, Non-Interactive logs can be 10x larger than Interactive logs—filter by target user or suspicious IPs when exporting.'
    ],
    faqs: [
      { q: 'Does AuditVane parse Non-Interactive Entra Sign-In JSON exports?', a: 'Yes! AuditVane accepts Interactive, Non-Interactive, and Service Principal Entra JSON exports identically and merges them with Purview CSVs.' },
      { q: 'Why does Get-MgAuditLogSignIn skip Non-Interactive logs by default?', a: 'Microsoft Graph defaults to interactiveUser unless you explicitly specify `signInEventTypes/any(t: t eq \'nonInteractiveUser\')` in the OData filter.' },
      { q: 'Can Conditional Access stop a stolen Non-Interactive refresh token?', a: 'Yes—Continuous Access Evaluation (CAE) and Sign-In Frequency Conditional Access rules force token re-evaluation when IP location, risk, or session revocation changes.' },
      { q: 'How long are Non-Interactive Sign-In logs retained?', a: '30 days on Entra ID P1/P2 (same as Interactive logs) unless streamed to Sentinel or Storage.' }
    ],
    relatedSlugs: [
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'decoding-sessionid-and-correlationid-across-purview-and-entra-logs',
      'primary-refresh-token-prt-and-session-cookie-replay-indicators'
    ]
  },
  {
    slug: 'spotting-suspicious-user-agents-python-axios-curl-in-entra-logs',
    layoutVariant: 'hunting',
    title: 'Spotting Suspicious User-Agents (python-requests, axios, curl) in Entra ID Logs',
    description: 'Identify AiTM cookie replay and automated BEC scripts by hunting scripted UserAgent strings inside Entra Sign-In JSON and Purview AuditData.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'suspicious user agents Entra ID logs',
    mitreId: 'T1550.001 / T1071.001',
    readTime: '9 min read',
    published: '2026-11-21',
    updated: '2026-12-05',
    directAnswer: 'Ordinary Office users authenticate with standard Edge, Chrome, Safari, or Outlook user-agents—whereas AiTM post-exploitation kits, credential sprayers, and mailbox dumpers frequently leave HTTP library strings like python-requests, axios, node-fetch, Go-http-client, curl, Boto3, PostmanRuntime, or legacy Edge/18 spoofs in Entra userAgent and Purview ExtendedProperties.UserAgent. AuditVane rule AV-003 flags all of them automatically.',
    intro: [
      'While top-tier red teams carefully clone modern Chrome or Edge User-Agent headers inside custom tooling, real-world cybercrime campaigns operate at scale—relying on mass-produced Node.js, Python, and Go scripts whose default HTTP client headers stick out like beacons in cloud logs.',
      'Hunting programmatic User-Agents across both Entra ID Sign-In logs and Purview `ExtendedProperties.UserAgent` catches everything from Tycoon/Evilginx helper scripts checking stolen tokens to automated IMAP password sprayers.'
    ],
    deepDive: [
      'Where do User-Agent strings hide across Microsoft 365 exports? In Entra Sign-In JSON exports, `userAgent` sits cleanly as a top-level property. In Purview Unified Audit Log CSVs, however, `UserAgent` is buried inside the nested `AuditData.ExtendedProperties` array (`{"Name":"UserAgent","Value":"axios/1.7.7"}`), making it invisible in Excel unless recursively flattened.',
      'AuditVane normalizes both locations automatically and triggers rule `AV-003` (Critical) whenever `python-requests`, `python/`, `axios/`, `node-fetch`, `go-http-client`, `curl/`, `boto3`, `postmanruntime`, `powershell`, or deprecated `Edge/18.`/`MSIE` strings appear.'
    ],
    scenario: [
      'At 08:12 UTC, an attacker tests stolen credentials/tokens captured via phishing against `finance.director@company.com` from `185.220.101.45` using an automated Node.js script emitting `axios/1.7.7`, followed an hour later by a credential spray attempt from `91.214.124.88` emitting `Boto3/1.34 Python/3.11`.',
      'Neither user-agent is normal for a Windows Edge finance user. AuditVane immediately flags both under `AV-003` Critical inside the merged timeline.'
    ],
    fieldTable: [
      ['python-requests / aiohttp / Python/', 'Python HTTP automation libraries', 'Seen in credential sprays & Graph mail scrapers'],
      ['axios / node-fetch', 'Node.js HTTP clients', 'Common in modern JS AiTM & BEC validation bots'],
      ['Go-http-client', 'Compiled Go offensive binaries', 'Frequent in distributed password-spray tooling'],
      ['curl/ / PostmanRuntime', 'CLI & API test clients', 'Suspicious on regular employee mailboxes'],
      ['Boto3 / PowerShell', 'Cloud SDK / scripted PowerShell calls', 'Check whether authorized IT automation or abuse'],
      ['Edge/18. or MSIE 11', 'Deprecated legacy browser signatures', 'Hardcoded static UA defaults in older kits']
    ],
    commandTitle: 'Hunt Programmatic User-Agents in Sentinel KQL & Purview PowerShell',
    commandSample: '// Sentinel KQL across Interactive & Non-Interactive logs:\nSigninLogs\n| union AADNonInteractiveUserSignInLogs\n| where UserAgent has_any ("python","axios","curl","go-http","node-fetch","postman","boto3","edge/18.")\n| summarize Hits=count(), IPs=make_set(IPAddress) by UserPrincipalName, UserAgent, AppDisplayName\n\n# PowerShell Purview ExtendedProperties extraction:\nImport-Csv .\\Purview.csv | ForEach-Object { $ad = $_.AuditData | ConvertFrom-Json; $ua = ($ad.ExtendedProperties | Where-Object Name -eq "UserAgent").Value; if ($ua -match "python|axios|curl|go-http") { "$($ad.CreationTime) | $($ad.UserId) | $ua" } }',
    commandOutputTitle: 'Sample Suspicious User-Agent Hunting Output',
    commandOutputSample: 'UserPrincipalName                  UserAgent              IPs\n-----------------                  ---------              ---\nhr.lead@contoso-demo.invalid       python-requests/2.32.3 ["194.26.135.210"]\nhr.lead@contoso-demo.invalid       curl/8.7.1             ["45.155.205.19"]',
    comparisonTitle: 'Expected Corporate User-Agents vs. High-Signal Script Signatures',
    comparisonHeaders: ['Actor Profile', 'Normal Expected UserAgent', 'Suspicious Compromise Signature'],
    comparisonRows: [
      ['Finance / HR / Executive', 'Mozilla/5.0 ... Edg/131, Chrome/131, MacOutlook', 'axios/*, python-requests/*, curl/*, Go-http-client'],
      ['DevOps / Cloud Engineer', 'Azure CLI, Edge/Chrome, vetted MSGraph scripts', 'Foreign residential proxy IP + python-requests'],
      ['Automated CI / Backup App', 'Service Principal / Managed Identity (no interactive UPN)', 'Interactive user UPN running Boto3 or PostmanRuntime']
    ],
    jsonTitle: 'Scripted UserAgent Hidden Inside Purview ExtendedProperties',
    jsonSample: '{\n  "CreationTime": "2026-12-01T08:12:04Z",\n  "Operation": "UserLoggedIn",\n  "RecordType": 15,\n  "UserId": "finance.director@contoso-demo.invalid",\n  "ClientIP": "185.220.101.45:51422",\n  "ExtendedProperties": [\n    { "Name": "UserAgent", "Value": "axios/1.7.7" },\n    { "Name": "RequestType", "Value": "OAuth2:Token" }\n  ]\n}',
    jsonWalkthrough: [
      'In Purview CSVs, axios/1.7.7 sits tucked inside ExtendedProperties[0].Value—which AuditVane promotes cleanly to AuditData.ExtendedProperties.UserAgent and flags immediately as AV-003 Critical.'
    ],
    triageSteps: [
      'Drop Entra Sign-In JSON and Purview UAL CSV exports into AuditVane and filter by AV-003 Critical findings.',
      'Check the actor UPN: separate vetted IT/DevOps automation accounts running from known build servers from interactive employee mailboxes.',
      'Pivot on the ClientIP and SessionId tied to any flagged UserAgent to trace every accessed mailbox item or SharePoint file.',
      'Revoke user sessions, reset credentials, and add confirmed proxy/VPS IPs to an Entra Named Location block if needed.'
    ],
    verificationChecklist: [
      'Zero unexpected python/axios/curl/go-http user-agents present on interactive user accounts.',
      'Authorized IT scripts migrated off interactive user accounts onto scoped Service Principals or Managed Identities.'
    ],
    pitfalls: [
      'Legitimate security scanners, SIEM connectors, and IT automation scripts running under service accounts can emit `python-requests` or `PowerShell`. Always check whether the UPN is a human user and whether the ClientIP belongs to your corporate datacenter.',
      'Conversely, sophisticated AiTM kits spoof a plausible Windows Chrome/Edge UserAgent—so never rely solely on `AV-003` to declare a clean bill of health; always combine it with IP/ASN (`AV-009`), MFA (`AV-004`), and InboxRule (`AV-001`) checks.'
    ],
    faqs: [
      { q: 'Where are User-Agents hidden inside Purview UAL CSV files?', a: 'Inside AuditData.ExtendedProperties as an object {Name: "UserAgent", Value: "..."}, which AuditVane flattens automatically.' },
      { q: 'Why does Edge/18 show up in phishing telemetry?', a: 'Older legacy phishing/spray toolkits often ship hardcoded legacy EdgeHTML/IE user-agent strings that stand out against modern Chromium Edge (Edg/120+).' },
      { q: 'Can attackers spoof a normal Chrome User-Agent?', a: 'Yes, which is why AuditVane pairs User-Agent hunting (AV-003) with multi-IP geo-velocity (AV-009) and behavioral rules (AV-001, AV-004, AV-005).' },
      { q: 'Does AuditVane check both Entra JSON and Purview CSV for User-Agents?', a: 'Yes—rule AV-003 evaluates Entra userAgent, Purview ExtendedProperties.UserAgent, and ClientInfoString together.' }
    ],
    relatedSlugs: [
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'how-to-flatten-auditdata-json-in-microsoft-365-unified-audit-log-csv',
      'clientinfostring-values-in-exchange-online-audit-logs-explained'
    ]
  },
  {
    slug: 'investigating-unauthorized-mfa-registration-security-info-changes',
    layoutVariant: 'playbook',
    title: 'Investigating Unauthorized MFA Registration & Security Info Changes in Entra Logs',
    description: 'Catch attacker persistence via My Sign-Ins, Authenticator app additions, and phone/FIDO2 changes in Microsoft Entra Audit and Purview UAL logs.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'unauthorized MFA registration Entra audit log',
    mitreId: 'T1098.005',
    readTime: '10 min read',
    published: '2026-11-22',
    updated: '2026-12-05',
    directAnswer: 'Within minutes of stealing an AiTM session or compromised password, threat actors browse to My Sign-Ins (mysignins.microsoft.com) to add their own phone number or Authenticator app—emitting "User registered security info" or "Admin registered security info" in Entra Audit and Purview UAL. AuditVane rule AV-004 treats every security-info mutation as Critical.',
    intro: [
      'A stolen browser session cookie eventually expires—so an attacker’s highest priority right after landing inside an employee’s Microsoft 365 account is converting fragile session access into durable persistence. Their favorite way to do that is registering a brand-new MFA device of their own.',
      'Because Microsoft allows multiple simultaneous authentication methods per user (for instance, keeping the victim’s iPhone Authenticator intact while silently adding a second Android TOTP app or SMS number), victims often never realize an attacker owns a parallel MFA key into their account.'
    ],
    deepDive: [
      'Every authentication method change emits events across both Entra Directory Audit Logs and Purview UAL (RecordType 8): `User registered security info`, `Admin registered security info`, `User deleted security info`, and `Update user` touching `StrongAuthenticationMethod`. Inspecting `targetResources` and `initiatedBy` reveals both the initiating IP and the exact method name (e.g., Authenticator App, Phone, FIDO2 passkey, or Software OATH).',
      'Critically, unless your Conditional Access rules protect the "Register security information" User Action (requiring a compliant device, trusted corporate location, or Temporary Access Pass), any attacker holding a stolen AiTM session cookie can enroll a new MFA method straight from a proxy IP without triggering any extra re-authentication!'
    ],
    scenario: [
      'Following an Evilginx login in Frankfurt (`194.26.135.210`), an attacker opens `My Sign-Ins` at 14:12:50 UTC and enrolls "Authenticator App - Pixel 8".',
      'Four hours later, Helpdesk resets the employee’s password—only for the attacker to re-enter cleanly using a leaked backup credential or password-reset loop because they still approve MFA via Pixel 8. Running the Entra Audit JSON through AuditVane fires `AV-004` immediately, pinpointing the exact rogue device for removal.'
    ],
    fieldTable: [
      ['User registered security info', 'Self-service MFA device or phone enrolled', 'Critical if IP mismatches corporate/home baseline'],
      ['Admin registered security info', 'Admin/Helpdesk registered MFA for user', 'Verify ticket or suspect admin account compromise'],
      ['User deleted security info', 'Existing MFA method removed', 'Attackers sometimes wipe victim devices to lock them out'],
      ['StrongAuthenticationMethod', 'Legacy/directory MFA array updated', 'Inspect ModifiedProperties NewValue/OldValue'],
      ['targetResources[].displayName', 'Name/type of MFA device added', 'Identifies exact phone or Authenticator to purge'],
      ['initiatedBy.user.ipAddress', 'IP address executing security info edit', 'Compare against known employee workstation IP']
    ],
    comparisonTitle: 'Self-Service vs. Admin Security Info Registration Risks',
    comparisonHeaders: ['Audit Event', 'Who Executed It', 'Containment & Hardening Check'],
    comparisonRows: [
      ['User registered security info', 'Compromised user session at My Sign-Ins', 'Protect "Register security info" User Action with CA Compliant Device/TAP'],
      ['Admin registered security info', 'Authentication Admin / Helpdesk / Global Admin', 'Verify helpdesk verification protocol & check admin account for takeover'],
      ['User deleted security info', 'User session or admin removing old device', 'Check if attacker locked out victim or replaced phone number']
    ],
    jsonTitle: 'Rogue MFA Registration in Entra Directory Audit Logs',
    jsonSample: '{\n  "id": "audit-9004",\n  "activityDateTime": "2026-12-02T14:12:50Z",\n  "activityDisplayName": "User registered security info",\n  "category": "UserManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "hr.lead@contoso-demo.invalid", "ipAddress": "194.26.135.210" } },\n  "targetResources": [\n    { "displayName": "Authenticator App - Pixel 8", "userPrincipalName": "hr.lead@contoso-demo.invalid" }\n  ]\n}',
    jsonWalkthrough: [
      'Look at initiatedBy.user.ipAddress (194.26.135.210 — matching the earlier Frankfurt AiTM login) and targetResources[0].displayName ("Authenticator App - Pixel 8")—giving exact evidence of which method must be deleted.'
    ],
    commandTitle: 'Audit & Delete Unauthorized Authentication Methods via Microsoft Graph',
    commandSample: 'Connect-MgGraph -Scopes "UserAuthenticationMethod.ReadWrite.All"\n$upn = "hr.lead@domain.com"\nGet-MgUserAuthenticationMethod -UserId $upn | Format-Table Id, @{N="MethodType";E={$_.AdditionalProperties["@odata.type"]}}, @{N="Details";E={$_.AdditionalProperties["displayName"] + $_.AdditionalProperties["phoneNumber"]}}\n\n# Delete confirmed rogue Microsoft Authenticator or Phone method:\nRemove-MgUserAuthenticationMicrosoftAuthenticatorMethod -UserId $upn -MicrosoftAuthenticatorAuthenticationMethodId "<ID>"\n# Remove-MgUserAuthenticationPhoneMethod -UserId $upn -PhoneAuthenticationMethodId "<ID>"',
    commandOutputTitle: 'Sample Graph Authentication Methods Audit',
    commandOutputSample: 'Id                                   MethodType                                              Details\n--                                   ----------                                              -------\n11aa22bb-33cc-44dd-55ee-667788990011 #microsoft.graph.microsoftAuthenticatorAuthenticationMethod iPhone 15 (Legitimate)\n99ff88ee-77dd-66cc-55bb-4433221100aa #microsoft.graph.microsoftAuthenticatorAuthenticationMethod Pixel 8 (ROGUE -> DELETE)',
    triageSteps: [
      'Drop Entra Directory Audit JSON or Purview UAL CSV into AuditVane and inspect all AV-004 Critical alerts.',
      'Run `Get-MgUserAuthenticationMethod` on the affected user to enumerate EVERY registered Authenticator app, phone number, email, software OATH token, and FIDO2 key.',
      'Verify every single method directly with the employee over a trusted phone call—never via email.',
      'Delete all unrecognized methods immediately using the matching `Remove-MgUserAuthentication*Method` cmdlet.',
      'Reset password, run `Revoke-MgUserSignInSession`, and inspect `My Sign-Ins` activity for OAuth consents.',
      'Create a Conditional Access policy targeting the "Register security information" User Action requiring either an Intune-compliant device, trusted office IP, or Temporary Access Pass (TAP).'
    ],
    verificationChecklist: [
      'Every remaining method in Get-MgUserAuthenticationMethod confirmed verbally by the legitimate employee.',
      'Conditional Access policy locking down security info registration verified active.',
      'Zero further security-info edits observed in post-containment logs.'
    ],
    pitfalls: [
      'Don’t forget Software OATH (`#microsoft.graph.softwareOathAuthenticationMethod`) and Email OTP (`emailAuthenticationMethod`) when auditing `Get-MgUserAuthenticationMethod`! Attackers sometimes add a standard TOTP authenticator seed (`softwareOath`) rather than the official Microsoft Authenticator app.',
      'If an attacker also enabled SSPR recovery email or phone fields, check `Get-MgUserAuthenticationEmailMethod` too.'
    ],
    faqs: [
      { q: 'Can an attacker add a new MFA device using only a stolen AiTM session cookie?', a: 'Yes, unless Conditional Access explicitly secures the "Register security information" User Action with a compliant device, trusted location, or phishing-resistant step-up.' },
      { q: 'Does Purview UAL capture MFA registrations as well as Entra Audit logs?', a: 'Yes! RecordType 8 (AzureActiveDirectory) records security-info registrations in Purview UAL for up to 180 days.' },
      { q: 'Why does AuditVane flag User deleted security info too?', a: 'Because attackers occasionally delete an employee’s legitimate phone/Authenticator to prevent recovery alerts or hijack the account.' },
      { q: 'How do I stop users from registering MFA from untrusted foreign IPs?', a: 'Create a Conditional Access policy targeting User Actions -> Register security information and require a trusted IP location or Intune-compliant device (issuing TAPs for remote onboarding).' }
    ],
    relatedSlugs: [
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'primary-refresh-token-prt-and-session-cookie-replay-indicators',
    layoutVariant: 'walkthrough',
    title: 'Primary Refresh Token (PRT) & Session Cookie Replay Indicators in Entra Logs',
    description: 'Recognize stolen PRT and browser cookie replay attacks across deviceDetail, tokenIssuerType, sessionId, and cross-location Entra Sign-In events.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'PRT replay indicators Entra sign-in logs',
    mitreId: 'T1550.004',
    readTime: '10 min read',
    published: '2026-11-23',
    updated: '2026-12-05',
    directAnswer: 'When infostealer malware or post-exploitation tools extract a Windows Primary Refresh Token (PRT) or browser session cookie (`ESTSAUTH`) from an endpoint, Entra Sign-In logs reveal the stolen sessionId or PRT-bound deviceId suddenly replaying from a foreign hosting/residential IP—often exhibiting mismatched OS/Browser strings or missing device compliance.',
    intro: [
      'Not every cloud account takeover begins with an email phishing link. Commodity infostealers (such as Lumma, StealC, and RedLine) and red-team road-token tools routinely dump live Entra browser cookies (`ESTSAUTHPERSISTENT`) or Windows CloudAP Primary Refresh Tokens straight from infected laptops.',
      'Because a stolen PRT already carries an MFA claim and device context, an attacker importing it on another machine bypasses passwords and MFA completely—unless defenders spot the endpoint-to-cloud telemetry mismatch or enforce Entra Token Protection.'
    ],
    deepDive: [
      'When analyzing Entra Sign-In JSON exports in AuditVane, inspect `deviceDetail` (`deviceId`, `operatingSystem`, `browser`, `isManaged`, `isCompliant`), `sessionId`, and `authenticationProcessingDetails` (`Is PRT Present`). A legitimate PRT sign-in originates from the corporate laptop’s IP and maintains consistent OS/Edge metadata.',
      'During cookie or PRT replay, you will frequently see the exact same `sessionId` jump from the employee’s corporate Windows laptop IP to a foreign VPS or residential proxy (`AV-009`), or see a `session` claiming a `Windows 10` device ID simultaneously operating alongside `python-requests` or unmanaged Chrome profiles (`isCompliant: false`).'
    ],
    scenario: [
      'An engineer’s personal Windows laptop executes a trojanized installer that dumps Chrome’s encrypted `ESTSAUTHPERSISTENT` cookies. Two hours later, Entra Sign-In JSON shows the exact `sessionId` previously bound to Austin, TX suddenly making Non-Interactive Exchange and Graph calls from `185.220.101.45` in Amsterdam (`deviceDetail.isCompliant: false`).',
      'Investigators correlate the `sessionId` inside AuditVane, revoke cloud tokens via `Revoke-MgUserSignInSession`, AND isolate the infected endpoint via EDR—preventing the attacker from immediately re-harvesting fresh tokens.'
    ],
    fieldTable: [
      ['sessionId', 'Shared across initial auth & stolen token refreshes', 'Same sessionId appearing across 2 ASNs/countries'],
      ['deviceDetail.deviceId', 'Entra ID device GUID', 'Check if device IP/OS matches corporate EDR telemetry'],
      ['deviceDetail.isCompliant / isManaged', 'Intune compliance & Entra Join status', 'Replay from attacker browser often flips to false'],
      ['authenticationProcessingDetails', 'Contains "Is PRT Present" & token metadata', 'Cross-check PRT usage against non-corporate IP'],
      ['tokenIssuerType', 'AzureAD vs. ADFS federated issuer', 'Anomalies expose SAML or token minting abuse'],
      ['userAgent mismatch', 'Sudden shift from Edge/Outlook to script/Linux', 'Strong sign of cookie export into attacker tooling']
    ],
    comparisonTitle: 'Normal Endpoint PRT Refresh vs. Stolen Cookie / PRT Replay',
    comparisonHeaders: ['Signal', 'Legitimate Managed Laptop', 'Stolen Cookie / PRT Replay'],
    comparisonRows: [
      ['Source IP & ASN', 'Consistent corporate VPN or employee home ISP', 'Sudden jump to hosting provider or foreign residential proxy'],
      ['sessionId Continuity', 'Single IP/device lineage', 'Identical sessionId used simultaneously from 2 continents'],
      ['Device Compliance', 'isCompliant = true, isManaged = true', 'Often false on browser cookie replay without TPM binding'],
      ['Remediation Needed', 'None', 'BOTH cloud Revoke-MgUserSignInSession AND endpoint EDR wipe!']
    ],
    jsonTitle: 'Cross-ASN Cookie / Token Replay Record in Entra Sign-In JSON',
    jsonSample: '{\n  "createdDateTime": "2026-12-02T17:15:40Z",\n  "userPrincipalName": "dev.ops@contoso-demo.invalid",\n  "sessionId": "aa11bb22-33cc-44dd-55ee-667788990011",\n  "ipAddress": "185.220.101.45",\n  "deviceDetail": {\n    "deviceId": "dev-0091-windows",\n    "operatingSystem": "Windows 10",\n    "browser": "Chrome 131.0",\n    "isCompliant": false,\n    "isManaged": false\n  },\n  "location": { "city": "Amsterdam", "countryOrRegion": "NL" }\n}',
    jsonWalkthrough: [
      'Look at `deviceDetail.isCompliant: false` alongside `sessionId` matching an earlier Austin session—showing a stolen browser session cookie replayed outside the managed corporate workstation.'
    ],
    commandTitle: 'Revoke Stolen Cloud Tokens & Inspect Registered Entra Devices',
    commandSample: 'Connect-MgGraph -Scopes "User.ReadWrite.All","Device.ReadWrite.All"\n$upn = "dev.ops@domain.com"\nRevoke-MgUserSignInSession -UserId $upn\nGet-MgUserRegisteredDevice -UserId $upn | Format-Table Id, DisplayName, OperatingSystem, ApproximateLastSignInDateTime, TrustType\n# Check Entra Conditional Access Token Protection readiness (requires Entra ID P2)',
    commandOutputTitle: 'Sample Registered Devices Review',
    commandOutputSample: 'Id                                   DisplayName     OperatingSystem TrustType\n--                                   -----------     --------------- ---------\ndev-0091-windows                     DEVOPS-LAPTOP01 Windows         AzureAd',
    triageSteps: [
      'Drop Entra Interactive and Non-Interactive Sign-In JSON exports into AuditVane and inspect AV-009 (Multi-Country / IP Hopping).',
      'Check `sessionId` continuity and `deviceDetail.deviceId` / `isCompliant` inside AuditVane’s Flattened Event Inspector.',
      'Run `Revoke-MgUserSignInSession` immediately to invalidate stolen refresh tokens.',
      'Check EDR / Defender for Endpoint on the physical host tied to `deviceId` for infostealers, malicious browser extensions, or LSASS/CloudAP cookie dumping.',
      'If endpoint compromise is confirmed, isolate/reimage the endpoint BEFORE allowing the user to sign back into M365.',
      'Enable **Entra ID Token Protection** (Conditional Access Session Control -> Require token protection for sign-in sessions) on supported Windows apps to cryptographically bind future PRTs/refresh tokens to the endpoint TPM.'
    ],
    verificationChecklist: [
      'Cloud sessions revoked via Revoke-MgUserSignInSession.',
      'Physical endpoint cleared or reimaged in EDR so active infostealers cannot steal newly minted PRTs.',
      'Registered Entra devices audited for unexpected attacker-joined Windows/Linux devices.'
    ],
    pitfalls: [
      'The #1 operational mistake in infostealer-driven M365 compromises is resetting the password and revoking cloud tokens while leaving the infostealer active on the employee’s laptop—within 5 minutes of the user logging back in, the malware uploads the fresh cookies straight back to the attacker.',
      'Also watch out for attackers registering their own device (`Add registered users to device`)—check `Get-MgUserRegisteredDevice` during cleanup.'
    ],
    faqs: [
      { q: 'How does Microsoft Entra Token Protection stop cookie and PRT theft?', a: 'Token Protection binds refresh tokens cryptographically to a hardware-backed TPM key on the Windows device—so even if malware steals the token bytes, replaying them from another machine fails signature verification.' },
      { q: 'How is PRT/cookie theft different from AiTM phishing?', a: 'AiTM captures cookies in transit via a reverse proxy website; PRT/cookie theft extracts them directly off an infected endpoint via infostealers or malicious extensions.' },
      { q: 'Does AuditVane show flattened deviceDetail fields?', a: 'Yes! Click any row in AuditVane to view every flattened deviceDetail.deviceId, operatingSystem, isCompliant, and sessionId value.' },
      { q: 'Does Revoke-MgUserSignInSession revoke an endpoint PRT?', a: 'It invalidates refresh tokens server-side in Entra ID so the stolen PRT cannot obtain new access tokens.' }
    ],
    relatedSlugs: [
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'decoding-sessionid-and-correlationid-across-purview-and-entra-logs',
      'impossible-travel-vs-vpn-false-positives-asn-and-ip-triage-in-entra'
    ]
  },
  {
    slug: 'device-code-phishing-detection-in-entra-id-sign-in-logs',
    layoutVariant: 'hunting',
    title: 'Device Code Flow Phishing Detection in Microsoft Entra ID Sign-In Logs',
    description: 'Hunt OAuth Device Code Authentication phishing attacks in Entra Sign-In JSON exports via authenticationProtocol = deviceCode and cross-IP issuance.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'device code phishing Entra ID logs',
    mitreId: 'T1528 / T1566',
    readTime: '9 min read',
    published: '2026-11-24',
    updated: '2026-12-05',
    directAnswer: 'In Microsoft Entra ID Sign-In logs, OAuth Device Code Phishing surfaces explicitly as authenticationProtocol = "deviceCode"—often tied to Microsoft first-party apps like Microsoft Authentication Broker or Azure CLI—where the attacker polling IP differs completely from the victim IP that typed the 8-character code on the genuine microsoft.com/devicelogin page.',
    intro: [
      'Unlike fake login pages that have to spoof Microsoft’s branding on an untrusted lookalike domain, Device Code Flow phishing sends victims directly to the legitimate `https://microsoft.com/devicelogin` URL.',
      'An attacker generates a fresh OAuth device authorization code from a VPS, emails or Teams-messages the victim pretending to share an encrypted document or Teams meeting setup, and convinces the employee to enter the 8-character code and approve MFA on Microsoft’s own official domain. The second the victim clicks Accept, Entra hands full OAuth tokens straight to the attacker’s polling script.'
    ],
    deepDive: [
      'Standard third-party OAuth consent restrictions do NOT block Device Code phishing because threat actors specify Microsoft first-party Client IDs (such as `Microsoft Authentication Broker`, `Microsoft Office`, or `Azure CLI`), which are pre-authorized in nearly every tenant.',
      'Fortunately, Entra Sign-In logs mark every device-code authentication unmistakably inside `authenticationProtocol: "deviceCode"`. Pairing `authenticationProtocol = deviceCode` searches with Geo-Velocity (`AV-009`) exposes device-code phishing immediately.'
    ],
    scenario: [
      'A threat actor messages three engineers via external Teams chat posing as "Enterprise Collaboration Upgrade" and instructs them to verify their device at `microsoft.com/devicelogin` using code `C8V9K2M1`. One engineer completes the prompt from Chicago, approving their own MFA.',
      'Within 2 seconds, the attacker’s Python script in Amsterdam (`185.220.101.45`) finishes polling the token endpoint and receives a valid Microsoft Graph refresh token—recorded in Entra Sign-In JSON with `authenticationProtocol: "deviceCode"`, `appDisplayName: "Microsoft Authentication Broker"`, and `ipAddress: "185.220.101.45"`.'
    ],
    fieldTable: [
      ['authenticationProtocol = deviceCode', 'Explicit Entra marker for OAuth device code flow', 'Extremely rare for normal office/HR/finance staff'],
      ['appDisplayName = Microsoft Authentication Broker', 'Common first-party client spoofed in kits', 'Also watch Azure CLI & Microsoft Office IDs'],
      ['resourceDisplayName = Microsoft Graph', 'High-privilege scopes requested', 'Grants mail, Teams, SharePoint & directory APIs'],
      ['Attacker IP != Victim IP', 'Attacker VPS polls Microsoft token endpoint', 'Triggers AV-009 multi-country/IP correlation'],
      ['userAgent = python-requests / curl', 'Polling script HTTP client', 'Triggers AuditVane AV-003 Critical'],
      ['CA Authentication Flows Control', 'Conditional Access policy blocking deviceCode', 'Permanent preventive fix in Entra ID']
    ],
    commandTitle: 'Hunt Device Code Sign-Ins in Sentinel KQL & Graph PowerShell',
    commandSample: '// Sentinel KQL hunt for Device Code authentications:\nSigninLogs\n| where AuthenticationProtocol == "deviceCode"\n| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, ResourceDisplayName, Location, UserAgent, ResultType\n\n# PowerShell Microsoft Graph check:\nGet-MgAuditLogSignIn -Filter "authenticationProtocol eq \'deviceCode\'" -Top 200 |\n  Select-Object CreatedDateTime, UserPrincipalName, IpAddress, AppDisplayName, @{N="Err";E={$_.Status.ErrorCode}}',
    commandOutputTitle: 'Sample Device Code Hunt Hit',
    commandOutputSample: 'CreatedDateTime      UserPrincipalName          IpAddress      AppDisplayName                Err\n---------------      -----------------          ---------      --------------                ---\n2026-12-03T11:04:19Z engineer@contoso.invalid   185.220.101.45 Microsoft Authentication Broker 0',
    comparisonTitle: 'Device Code Phishing vs. Standard Third-Party OAuth Consent Phishing',
    comparisonHeaders: ['Attribute', 'Third-Party OAuth Consent Phish', 'OAuth Device Code Flow Phish'],
    comparisonRows: [
      ['Client App Used', 'Attacker-registered multi-tenant AppId', 'Microsoft first-party Client IDs (Broker, Office, Azure CLI)'],
      ['Blocked by User Consent Lock?', 'Yes — "Do not allow user consent" stops it', 'NO — First-party Microsoft apps bypass third-party consent locks'],
      ['Key Sign-In Log Field', 'Consent to application / OAuth2PermissionGrant', 'authenticationProtocol = "deviceCode"'],
      ['Preventive CA Control', 'Enterprise App User Consent settings', 'Conditional Access -> Authentication flows -> Block Device code']
    ],
    jsonTitle: 'Entra Device Code Flow Sign-In JSON Sample',
    jsonSample: '{\n  "createdDateTime": "2026-12-03T11:04:19Z",\n  "userPrincipalName": "engineer@contoso-demo.invalid",\n  "appDisplayName": "Microsoft Authentication Broker",\n  "resourceDisplayName": "Microsoft Graph",\n  "authenticationProtocol": "deviceCode",\n  "ipAddress": "185.220.101.45",\n  "userAgent": "python-requests/2.32.3",\n  "conditionalAccessStatus": "success",\n  "status": { "errorCode": 0 }\n}',
    jsonWalkthrough: [
      'Notice the combination of authenticationProtocol: "deviceCode", Microsoft Authentication Broker, and python-requests/2.32.3—confirming a polling script captured the token remotely.'
    ],
    triageSteps: [
      'Export Entra Interactive and Non-Interactive Sign-In JSON and drop into AuditVane.',
      'Type `deviceCode` into AuditVane’s Search bar (this matches `authenticationProtocol: deviceCode` inside the flattened Event Inspector).',
      'Inspect every IP address, UserAgent (`AV-003`), and downstream Graph/Exchange event tied to that `sessionId`.',
      'Run `Revoke-MgUserSignInSession` immediately to invalidate the attacker’s issued refresh token.',
      'Deploy a Conditional Access policy targeting **All Users -> All Resources -> Condition: Authentication flows -> Device code flow -> Grant: Block access** (excluding only explicitly vetted IoT/meeting-room service accounts if any exist).'
    ],
    verificationChecklist: [
      'Zero unexpected authenticationProtocol = deviceCode successes in the past 30 days.',
      'Conditional Access policy blocking Device Code flow enabled and confirmed blocking test attempts (error 53003).',
      'Compromised user sessions revoked and Purview UAL swept for mail/SharePoint access.'
    ],
    pitfalls: [
      'Because the employee enters the device code on the genuine `microsoft.com/devicelogin` URL and satisfies MFA themselves, MFA notifications show the employee’s own approval—never assume an approved MFA prompt proves the session wasn’t phished via Device Code.',
      'Even Conditional Access policies requiring FIDO2/Passkeys will succeed during Device Code phishing unless you explicitly block the Device Code authentication flow or enforce Compliant Device.'
    ],
    faqs: [
      { q: 'Does standard MFA or FIDO2 stop Device Code Phishing?', a: 'No! The victim happily completes their own MFA or FIDO2 login on microsoft.com/devicelogin, which hands the resulting token directly to the attacker’s remote poller.' },
      { q: 'Can you block Device Code flow completely in Microsoft Entra ID?', a: 'Yes. Entra Conditional Access includes a dedicated "Authentication flows" condition allowing you to block "Device code flow" tenant-wide.' },
      { q: 'How do I check for Device Code phishing inside AuditVane?', a: 'Load your Entra Sign-In JSON file into AuditVane and type `deviceCode` in the Search bar to inspect all matching events.' },
      { q: 'Why didn’t restricting User OAuth Consent stop this attack?', a: 'Because Device Code kits impersonate Microsoft’s own pre-authorized first-party client IDs (such as Azure CLI or Microsoft Office).' }
    ],
    relatedSlugs: [
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'investigating-illicit-oauth-consent-grants-in-m365-and-entra-logs',
      'conditional-access-status-failure-success-notapplied-forensic-guide'
    ]
  },
  {
    slug: 'conditional-access-status-failure-success-notapplied-forensic-guide',
    layoutVariant: 'reference',
    title: 'Conditional Access Status Explained: Success, Failure & NotApplied in Forensics',
    description: 'Interpret conditionalAccessStatus and appliedConditionalAccessPolicies in Entra ID Sign-In logs to catch policy gaps and bypasses during breaches.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'conditionalAccessStatus notApplied failure Entra',
    mitreId: 'T1556 / T1078',
    readTime: '9 min read',
    published: '2026-11-25',
    updated: '2026-12-05',
    directAnswer: 'In Microsoft Entra Sign-In logs, conditionalAccessStatus = "failure" means at least one Grant control blocked the login, "success" means all targeted Conditional Access policies passed, and "notApplied" means NO Conditional Access policy applied to that user, cloud app, or legacy protocol—frequently exposing unguarded gaps exploited by intruders.',
    intro: [
      'Seeing `conditionalAccessStatus: "notApplied"` on an external login to Microsoft Graph or Exchange Online is one of the fastest ways to spot an identity architecture blind spot during an incident. It literally tells you that every single Conditional Access guardrail in your tenant skipped that authentication flow.',
      'Even more valuable, inspecting the nested `appliedConditionalAccessPolicies` array inside Entra Sign-In JSON explains policy by policy *why* a rule matched, blocked, passed, or skipped (`conditionsNotSatisfied`, `reportOnlyFailure`, or user exclusions).'
    ],
    deepDive: [
      'Every Entra Sign-In record includes both the top-level `conditionalAccessStatus` summary (`success`, `failure`, `notApplied`) and an array `appliedConditionalAccessPolicies[]` listing each tenant policy’s `displayName`, `enforcedGrantControls`, `result`, and `conditionsNotSatisfied`.',
      'Crucially, policies running in **Report-Only** mode leave `reportOnlyFailure` inside `appliedConditionalAccessPolicies`—allowing responders to spot active attacker sessions that *would* have been stopped had the policy been flipped from Report-Only to On. AuditVane flattens these policy arrays automatically and surfaces `failure` events under rule `AV-006`.'
    ],
    scenario: [
      'After an incident hits a legacy service mailbox, the IT director insists "MFA is mandatory for all users." Loading Entra Sign-In JSON into AuditVane reveals `conditionalAccessStatus: "notApplied"` on a successful login from Bucharest (`45.155.205.19`) via `IMAP4`.',
      'Opening the Event Inspector shows `appliedConditionalAccessPolicies[0].conditionsNotSatisfied = "clientApps"` on the company’s MFA policy—proving the policy targeted Browser and Mobile/Desktop apps only, leaving IMAP4 completely unguarded.'
    ],
    fieldTable: [
      ['conditionalAccessStatus = success', 'All enforced CA rules targeting this login passed', 'Still verify WHICH grant passed (MFA vs. Compliant Device)'],
      ['conditionalAccessStatus = failure', 'At least one active CA policy blocked login', 'Triggers AuditVane AV-006; password likely valid!'],
      ['conditionalAccessStatus = notApplied', 'Zero CA policies matched this authentication', 'Audit user exclusions, app exclusions, or legacy clientApps'],
      ['result = reportOnlyFailure', 'Policy in Report-Only would have blocked login', 'Strong signal to enable policy immediately'],
      ['conditionsNotSatisfied', 'Lists exact condition that failed to trigger CA', 'Look for users, applications, clientApps, or locations'],
      ['enforcedGrantControls', 'Exact control satisfied (Mfa, CompliantDevice)', 'Proves whether device compliance or only MFA applied']
    ],
    comparisonTitle: 'Interpreting Conditional Access Verdicts in DFIR',
    comparisonHeaders: ['CA Status', 'Token Issued?', 'Forensic Meaning & Next Step'],
    comparisonRows: [
      ['success (errorCode 0)', 'Yes', 'Policy passed—check whether AiTM MFA satisfaction or unmanaged device slipped through'],
      ['failure (errorCode 53003)', 'No', 'CA blocked the login! Check IP—if malicious, reset the user password immediately'],
      ['notApplied (errorCode 0)', 'Yes', 'Policy gap! Check excluded groups, excluded apps, legacy clientApps, or Security Defaults'],
      ['reportOnlyFailure', 'Depends on enforced policies', 'Policy in Audit/Report-Only caught an anomaly without blocking it']
    ],
    jsonTitle: 'Applied Conditional Access Policy Gap Inside Entra Sign-In JSON',
    jsonSample: '{\n  "userPrincipalName": "hr.lead@contoso-demo.invalid",\n  "clientAppUsed": "IMAP4",\n  "conditionalAccessStatus": "notApplied",\n  "appliedConditionalAccessPolicies": [\n    {\n      "displayName": "CA01 - Require MFA All Users",\n      "result": "notApplied",\n      "conditionsNotSatisfied": "clientApps"\n    }\n  ],\n  "status": { "errorCode": 0 }\n}',
    jsonWalkthrough: [
      'The nested `conditionsNotSatisfied: "clientApps"` pinpoints the exact misconfiguration: the MFA rule never fired on IMAP4, leaving the door open.'
    ],
    commandTitle: 'Hunt Conditional Access Gaps & Blocks in Sentinel KQL',
    commandSample: '// Find successful logins where Conditional Access was NOT applied:\nSigninLogs\n| where ConditionalAccessStatus == "notApplied" and ResultType == 0\n| summarize Hits=count(), Apps=make_set(AppDisplayName), Clients=make_set(ClientAppUsed), IPs=make_set(IPAddress) by UserPrincipalName\n| order by Hits desc\n\n// Find accounts blocked by CA (error 53003) that still need password resets:\nSigninLogs | where ResultType == "53003" | project TimeGenerated, UserPrincipalName, IPAddress, ConditionalAccessPolicies',
    commandOutputTitle: 'Sample Conditional Access Gap Discovery',
    commandOutputSample: 'UserPrincipalName                  Hits Apps                         Clients          IPs\n-----------------                  ---- ----                         -------          ---\nhr.lead@contoso-demo.invalid       3    ["Legacy Mail Sync"]         ["IMAP4"]        ["45.155.205.19"]',
    triageSteps: [
      'Drop Entra Sign-In JSON exports into AuditVane and check AV-006 (CA failures) and AV-002 (legacy client gaps).',
      'Search AuditVane for `notApplied` across `conditionalAccessStatus` to spot any successful external login skipping Conditional Access.',
      'Open the Event Inspector on `notApplied` rows and read `appliedConditionalAccessPolicies` -> `conditionsNotSatisfied` to diagnose whether a user exclusion, app exclusion, or `clientApps` condition skipped enforcement.',
      'Audit all Conditional Access user exclusion groups—ensure only true break-glass `.onmicrosoft.com` accounts are excluded.',
      'Promote high-value `reportOnlyFailure` policies (like Device Code flow blocks or Risky Sign-In blocks) to On.'
    ],
    verificationChecklist: [
      'Zero unexpected external logins showing conditionalAccessStatus = notApplied.',
      'All CA user exclusion groups reviewed and stripped of ordinary employees or admins.',
      'Accounts hitting 53003 from foreign IPs given mandatory password resets.'
    ],
    pitfalls: [
      'Tenants running **Microsoft Entra Security Defaults** (rather than Conditional Access) ALWAYS log `conditionalAccessStatus: "notApplied"` because Security Defaults enforces protections outside the Conditional Access policy engine. Confirm whether the tenant uses Conditional Access or Security Defaults before assuming an outage.',
      'Certain Microsoft background token broker checks or Windows sign-in telemetry also legitimately emit `notApplied` when targeting non-user resource endpoints—check `appDisplayName` and `ipAddress` context first.'
    ],
    faqs: [
      { q: 'Why does conditionalAccessStatus show notApplied when Conditional Access is turned on?', a: 'Typical causes are excluded user groups, excluded cloud applications, legacy clientAppUsed protocols not targeted by the rule, or non-user resource registrations.' },
      { q: 'Should I investigate failed CA sign-ins (`failure` / 53003)?', a: 'Yes! When an external attacker triggers 53003, it frequently means they already possess the user’s valid password and only got stopped by a geo or device rule.' },
      { q: 'Does AuditVane flatten appliedConditionalAccessPolicies?', a: 'Yes! Clicking any Entra Sign-In row in AuditVane expands every policy’s displayName, result, and conditionsNotSatisfied in the Event Inspector.' },
      { q: 'What is reportOnlyFailure?', a: 'It indicates a Conditional Access policy currently in Report-Only test mode would have blocked that specific sign-in if switched to Enforced.' }
    ],
    relatedSlugs: [
      'entra-id-sign-in-error-codes-50126-50074-50076-53003-cheat-sheet',
      'legacy-exchange-protocols-imap-pop3-smtp-auth-audit-log-hunting',
      'break-glass-emergency-account-monitoring-in-entra-sign-in-logs'
    ]
  },
  {
    slug: 'entra-id-identity-protection-risk-levels-and-risk-detections-explained',
    layoutVariant: 'reference',
    title: 'Entra ID Identity Protection Risk Levels & Risk Detections in Sign-In Logs',
    description: 'Understand riskLevelDuringSignIn, riskLevelAggregated, and riskEventTypes_v2 in Entra Sign-In JSON exports to prioritize real account takeovers.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'riskLevelDuringSignIn riskEventTypes_v2 Entra',
    mitreId: 'T1078 / Identity Risk',
    readTime: '9 min read',
    published: '2026-11-26',
    updated: '2026-12-05',
    directAnswer: 'Microsoft Entra ID embeds automated threat intelligence verdicts directly inside Sign-In JSON exports via riskLevelDuringSignIn, riskLevelAggregated, and riskEventTypes_v2—surfacing anonymousIPAddress, unfamiliarFeatures, impossibleTravel, and AiTM token anomalies. AuditVane rule AV-006 automatically elevates medium and high risk sign-ins for immediate review.',
    intro: [
      'Before running a single external IP reputation lookup, check what Microsoft’s own threat intelligence already flagged inside your exported Entra Sign-In JSON. Entra ID Identity Protection continuously scores authentications against Tor/proxy exits, leaked credential dumps, and AiTM phishing fingerprints—storing those risk flags right inside each sign-in event.',
      'Knowing how to read `riskLevelDuringSignIn` vs. `riskLevelAggregated`, `riskState`, and `riskEventTypes_v2` separates noisy low-confidence alerts from urgent live takeovers.'
    ],
    deepDive: [
      'Pay close attention to the distinction between `riskLevelDuringSignIn` (computed synchronously in real time at the millisecond of login) and `riskLevelAggregated` (which merges real-time risk with asynchronous offline detections computed minutes or hours later, such as impossible travel, malware-linked IPs, or confirmed AiTM token anomalies).',
      'Even in tenants holding Entra ID P1 (which lacks automated risk-based Conditional Access blocking included in P2), Entra still logs many risk detections in JSON—meaning P1 organizations often show `riskLevelDuringSignIn: "high"` alongside `status.errorCode: 0` unless an analyst checks the logs!'
    ],
    scenario: [
      'An organization licensed on Microsoft 365 Business Premium (Entra ID P1) exports Sign-In JSON during an email fraud investigation. Because P1 doesn’t auto-remediate high-risk sign-ins via Conditional Access, the attacker logged straight in with `errorCode: 0`.',
      'Loading the JSON into AuditVane triggers `AV-006` immediately on three rows carrying `riskLevelDuringSignIn: "high"` and `riskEventTypes_v2: ["anonymizedIPAddress", "unfamiliarFeatures"]`—pinpointing the exact compromise window in one click.'
    ],
    fieldTable: [
      ['riskLevelDuringSignIn', 'Real-time risk score evaluated at login', 'Flagged High by AuditVane AV-006 if medium/high'],
      ['riskLevelAggregated', 'Combined real-time + offline delayed score', 'Often rises to high after offline AiTM correlation'],
      ['riskState', 'atRisk, confirmedCompromised, dismissed, remediated', 'atRisk requires immediate analyst review'],
      ['riskEventTypes_v2: anonymizedIPAddress', 'Tor, anonymous VPN, or proxy exit IP', 'Strong AiTM & credential-stuffing indicator'],
      ['riskEventTypes_v2: unfamiliarFeatures', 'Anomalous IP, ASN, browser, & device mix', 'Classic post-phish session replay signature'],
      ['riskEventTypes_v2: mcasImpossibleTravel', 'Defender for Cloud Apps rapid geo-velocity', 'Cross-check ASN & UserAgent (AV-003/AV-009)']
    ],
    comparisonTitle: 'Real-Time vs. Offline Entra Risk Detections',
    comparisonHeaders: ['Risk Field / Timing', 'When It Updates', 'Key Forensic Consideration'],
    comparisonRows: [
      ['riskLevelDuringSignIn', 'Synchronously at login time', 'Can read "none" on brand-new proxy before offline models score it'],
      ['riskLevelAggregated', 'Real-time + offline (minutes to hours later)', 'Always re-export logs slightly later if initial risk was "none"'],
      ['riskState = confirmedCompromised', 'Admin or automated Identity Protection verdict', 'Password + token revocation mandatory'],
      ['Entra P1 vs. Entra P2', 'P1 logs basic detections; P2 adds full offline + Risk CA', 'P1 tenants MUST actively monitor logs since CA cannot auto-block by Risk']
    ],
    jsonTitle: 'Entra Sign-In Risk Detections Array',
    jsonSample: '{\n  "createdDateTime": "2026-12-02T14:11:18Z",\n  "userPrincipalName": "hr.lead@contoso-demo.invalid",\n  "ipAddress": "194.26.135.210",\n  "riskLevelDuringSignIn": "high",\n  "riskLevelAggregated": "high",\n  "riskState": "atRisk",\n  "riskEventTypes_v2": ["anonymizedIPAddress", "unfamiliarFeatures"],\n  "status": { "errorCode": 0 }\n}',
    jsonWalkthrough: [
      'Both real-time and aggregated risk read high, riskState sits atRisk, and riskEventTypes_v2 specifies anonymizedIPAddress + unfamiliarFeatures—yet errorCode is 0 because existing CA policies did not block medium/high sign-in risk.'
    ],
    commandTitle: 'Query Risky Users & Detections via Microsoft Graph & KQL',
    commandSample: 'Connect-MgGraph -Scopes "IdentityRiskEvent.Read.All","IdentityRiskyUser.Read.All"\nGet-MgRiskDetection -Filter "riskLevel eq \'high\'" -Top 100 | Format-Table ActivityDateTime, UserPrincipalName, RiskEventType, IpAddress, DetectionTimingType\n\n// Sentinel KQL:\nSigninLogs | where RiskLevelDuringSignIn in ("high","medium") or RiskLevelAggregated in ("high","medium")\n| project TimeGenerated, UserPrincipalName, IPAddress, RiskLevelDuringSignIn, RiskLevelAggregated, RiskEventTypes_V2, ResultType',
    commandOutputTitle: 'Sample Risk Detection Query Output',
    commandOutputSample: 'ActivityDateTime     UserPrincipalName             RiskEventType        IpAddress       DetectionTimingType\n----------------     -----------------             -------------        ---------       -------------------\n2026-12-02T14:11:18Z hr.lead@contoso-demo.invalid  anonymizedIPAddress  194.26.135.210  realtime',
    triageSteps: [
      'Drop Entra Sign-In JSON exports into AuditVane and click AV-006 detections to isolate medium and high risk authentications.',
      'Open the Event Inspector to inspect `riskEventTypes_v2` and `riskState` alongside `userAgent` and `deviceDetail`.',
      'Prioritize any `riskLevelDuringSignIn: high` or `confirmedCompromised` event that returned `errorCode: 0`.',
      'Revoke user sessions (`Revoke-MgUserSignInSession`), reset credentials, and inspect Exchange/SharePoint UAL logs.',
      'Only click "Dismiss user risk" or "Confirm user safe" in Entra Protection after verbally verifying the sign-in with the employee—dismissing resets Identity Protection risk scores.',
      'On Entra ID P2 tenants, configure Risk-Based Conditional Access requiring Password Change + MFA on High User Risk and Phishing-Resistant MFA on Medium/High Sign-In Risk.'
    ],
    verificationChecklist: [
      'All atRisk and high riskLevelDuringSignIn users triaged and confirmed.',
      'Compromised accounts explicitly marked Confirm compromised (or remediated) rather than dismissed prematurely.',
      'Sign-in risk Conditional Access policies enabled where Entra P2 is licensed.'
    ],
    pitfalls: [
      'Clicking "Confirm user safe" prematurely in Entra ID Identity Protection clears `atRisk` status and tells Microsoft’s ML models that the attacker IP/behavior was benign—always confirm with the real employee first.',
      'Remember that `Entra ID P1` / Business Premium tenants do NOT support Risk-Based Conditional Access policies, making active log inspection via Sentinel or AuditVane essential.'
    ],
    faqs: [
      { q: 'Why does riskLevelAggregated sometimes differ from riskLevelDuringSignIn?', a: 'Offline threat intelligence detections (such as delayed AiTM correlation, impossible travel, or leaked credential matches) update riskLevelAggregated asynchronously after login.' },
      { q: 'What does riskState = confirmedCompromised mean?', a: 'Either an analyst or Identity Protection marked the identity confirmed breached—requiring credential reset and token revocation before resuming access.' },
      { q: 'Does AuditVane flag Identity Protection risk levels automatically?', a: 'Yes, rule AV-006 flags both medium and high riskLevelDuringSignIn and riskLevelAggregated entries.' },
      { q: 'What triggers anonymizedIPAddress?', a: 'Microsoft detects known Tor nodes, commercial anonymous VPN endpoints, and abused proxy infrastructure.' }
    ],
    relatedSlugs: [
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'impossible-travel-vs-vpn-false-positives-asn-and-ip-triage-in-entra',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment'
    ]
  },
  {
    slug: 'impossible-travel-vs-vpn-false-positives-asn-and-ip-triage-in-entra',
    layoutVariant: 'hunting',
    title: 'Impossible Travel vs. VPN False Positives: ASN & IP Triage in Entra Sign-In Logs',
    description: 'Distinguish genuine multi-country BEC/AiTM account takeovers from corporate VPNs, iCloud Private Relay, and mobile carrier hopping in Entra logs.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'impossible travel false positive ASN Entra ID',
    mitreId: 'T1078',
    readTime: '9 min read',
    published: '2026-11-27',
    updated: '2026-12-05',
    directAnswer: 'Genuine Impossible Travel account takeovers don’t just shift coordinates—they shift Autonomous System Number (ASN), device compliance, and browser UserAgent simultaneously (e.g., jumping from a US Windows Edge workstation to a European VPS running axios or OWA MailItemsAccessed). Corporate VPNs and Apple iCloud Private Relay stay aligned with known ASNs and consistent managed devices.',
    intro: [
      'Impossible travel alerts are the single biggest source of SOC alert fatigue in cloud identity monitoring. Remote employees running split-tunnel VPNs, Cloudflare WARP, Apple iCloud Private Relay, or 5G carrier gateways hop across state and national IP geolocation databases every day.',
      'Blindly treating every location shift as a breach wastes hours—yet blindly dismissing Impossible Travel as "probably a VPN" guarantees you miss real AiTM cookie replays. The key lies in triangulating ASN, deviceId/compliance, UserAgent, and immediate post-login Exchange actions.'
    ],
    deepDive: [
      'AuditVane rule `AV-009` dynamically tracks distinct countries and non-private source IPs per user across all merged Purview CSV and Entra JSON files, surfacing any actor operating across `>= 2` countries or `>= 3` external IPs. From there, comparing the flagged rows inside the Event Inspector makes false-positive triage fast and objective.',
      'Check four context fields before dismissing or escalating: `autonomousSystemNumber` (known corporate SASE/VPN ASN vs. rented hosting provider like DigitalOcean, OVH, M247, or foreign residential proxy), `deviceDetail.isCompliant` / `deviceId`, `userAgent` / `ClientInfoString`, and whether Inbox Rules (`AV-001`) or MFA additions (`AV-004`) happened right after the IP change.'
    ],
    scenario: [
      'Two alerts fire on the same morning. User A hops from Dallas (AT&T Wireless) to Ashburn, VA (Zscaler Cloud ASN `22616`) within 3 minutes—same corporate Windows `deviceId`, `isCompliant: true`, same `Edg/131` browser, zero rule edits -> clean corporate SASE egress.',
      'User B hops from Austin, TX to Frankfurt, DE (`194.26.135.210`, hosting ASN) and Bucharest, RO (`45.155.205.19`) within 9 minutes—`isCompliant: false`, `python-requests/2.32.3` + `curl/8.7.1`, immediately opening `My Sign-Ins` -> confirmed AiTM takeover.'
    ],
    fieldTable: [
      ['autonomousSystemNumber (ASN)', 'Network operator owning the IP block', 'Corporate SASE/ISP ASN vs. hosting/VPS or Tor ASN'],
      ['deviceDetail.isCompliant / deviceId', 'Managed laptop hardware fingerprint', 'Consistent managed deviceId favors VPN/roaming'],
      ['userAgent / ClientInfoString', 'HTTP client signature', 'Sudden swap from Edg/131 to axios/python proves attack'],
      ['location.city / countryOrRegion', 'MaxMind/Microsoft IP geolocation', 'Can lag behind mobile carrier IP reassignments'],
      ['Downstream Exchange/Entra Edits', 'MailItemsAccessed, InboxRule, MFA Add', 'Never ignore geo-shift followed by AV-001 or AV-004'],
      ['AuditVane AV-009 Dynamic Correlation', 'Counts unique countries & external IPs/actor', 'Works across merged Purview + Entra logs automatically']
    ],
    commandTitle: 'Triage Distinct Countries, ASNs & User-Agents per Actor in KQL',
    commandSample: 'SigninLogs\n| where TimeGenerated > ago(7d) and ResultType == 0\n| extend Country = tostring(LocationDetails.countryOrRegion), ASN = tostring(NetworkLocationDetails)\n| summarize Countries=make_set(Country), IPs=make_set(IPAddress), UAs=make_set(UserAgent), CompliantFlags=make_set(DeviceDetail.isCompliant) by UserPrincipalName\n| where array_length(Countries) > 1 or array_length(IPs) >= 3',
    commandOutputTitle: 'Sample Multi-Location Triage Table',
    commandOutputSample: 'UserPrincipalName             Countries          IPs                                   UAs                                          CompliantFlags\n-----------------             ---------          ---                                   ---                                          --------------\nhr.lead@contoso.invalid       ["US","DE","RO"]   ["203.0.113.77","194.26.135.210",...] ["Mozilla/5.0...","python-requests","curl"]  [true,false]',
    comparisonTitle: 'Benign VPN/Relay Hop vs. True Impossible Travel Compromise',
    comparisonHeaders: ['Context Signal', 'Corporate VPN / iCloud Private Relay', 'Malicious Proxy / AiTM Replay'],
    comparisonRows: [
      ['ASN / Network Owner', 'Known Zscaler, Palo Alto, Cloudflare, Apple Relay, local ISP', 'Hosting/VPS datacenter (M247, OVH, Contabo) or foreign residential ISP'],
      ['Device State', 'Same Entra deviceId / compliant Windows or iOS device', 'Unmanaged / unknown device (`isCompliant: false`)'],
      ['UserAgent Continuity', 'Matches baseline Safari/Edge/Outlook', 'Switches OS or reveals scripted library (python/axios/curl)'],
      ['Post-Login Behavior', 'Ordinary Outlook/Teams work', 'Immediate My Sign-Ins, InboxRule, or sensitive keyword search']
    ],
    jsonTitle: 'Multi-Country ASN & Compliance Divergence in Entra JSON',
    jsonSample: '{\n  "userPrincipalName": "exec@contoso-demo.invalid",\n  "ipAddress": "185.220.101.45",\n  "autonomousSystemNumber": 205100,\n  "location": { "city": "Amsterdam", "countryOrRegion": "NL" },\n  "deviceDetail": { "browser": "Edge 131", "isCompliant": false, "isManaged": false },\n  "userAgent": "axios/1.7.7"\n}',
    jsonWalkthrough: [
      'Notice how looking strictly at city/country isn’t enough—combining ASN (`205100`), `isCompliant: false`, and `axios/1.7.7` removes any possibility of a harmless corporate VPN false positive.'
    ],
    triageSteps: [
      'Load Entra Sign-In JSON and Purview UAL CSV together into AuditVane and click AV-009 (Multi-Country / IP Hopping).',
      'Compare every IP in AuditVane’s Top Source IPs chart against your organization’s documented SASE/VPN egress ranges.',
      'Open two contrasting rows (home/office baseline vs. unfamiliar IP) in the Event Inspector to compare `deviceDetail.deviceId`, `isCompliant`, and `UserAgent`.',
      'Check the UTC timeline immediately following the foreign IP event for AV-001 (InboxRule), AV-004 (MFA), AV-005 (OAuth), or AV-007 (Search/MailItemsAccessed).',
      'Verify travel or personal VPN usage directly with the user out-of-band if indicators look ambiguous.',
      'Maintain a documented Named Location allowlist of approved corporate VPN egress CIDRs in Entra ID to suppress future alert noise.'
    ],
    verificationChecklist: [
      'Corporate VPN / SASE egress IPs documented and separated from attacker infrastructure.',
      'Every non-compliant multi-country IP verified benign or contained.',
      'Any malicious proxy/VPS IPs added to IOC block lists (see IOC guide).'
    ],
    pitfalls: [
      'Do NOT dismiss an Impossible Travel or unfamiliar login alert solely because the geolocation happens to match the victim’s own home country or city! Modern Tycoon/Evilginx operators routinely rent residential SOCKS proxies in the exact US/UK/EU state of their victim specifically to evade geo-fencing.',
      'Conversely, Microsoft Edge’s built-in "Microsoft Edge Secure Network" or Apple iCloud Private Relay can route Safari/Edge traffic through nearby regional relay ASNs—confirm approved privacy proxy policies before escalating.'
    ],
    faqs: [
      { q: 'Why do modern BEC attackers rent domestic residential proxies?', a: 'Using a proxy inside the victim’s own country or metro area bypasses simple country-blocking Conditional Access policies and blends into ordinary city geolocations.' },
      { q: 'How does AuditVane rule AV-009 work?', a: 'AV-009 dynamically aggregates distinct country codes and non-private external IPs per actor across your entire loaded dataset, flagging accounts with >=2 countries or >=3 distinct IPs.' },
      { q: 'What makes a same-country IP still clearly malicious?', a: 'Sudden shifts in UserAgent, unmanaged deviceDetail (`isCompliant: false`), hosting/proxy ASN ownership, or immediate InboxRule/MFA tampering.' },
      { q: 'Should I exclude corporate VPN IPs from Named Locations?', a: 'Yes—defining corporate office and SASE VPN egress IPs as Trusted Named Locations in Entra ID cuts noise dramatically and prevents false Impossible Travel alerts.' }
    ],
    relatedSlugs: [
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'spotting-suspicious-user-agents-python-axios-curl-in-entra-logs',
      'building-a-clean-ioc-list-from-m365-incident-logs-for-firewall-blocks'
    ]
  }
];

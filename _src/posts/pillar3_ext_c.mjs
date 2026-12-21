export const PILLAR_3_EXT_C = [
  {
    slug: 'aadsts70044-session-max-age-expired-entra',
    layoutVariant: 'playbook',
    seoTitle: 'AADSTS70044 Session Max Age Log Guide',
    title: 'AADSTS70044 Forensics: CA Session Lifetime & Max Age Expirations in Entra',
    description: 'Diagnose AADSTS70044 Conditional Access session max-age errors in Entra ID sign-in logs to spot expired stolen cookies and federated timestamp drift.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS70044 session expired',
    mitreId: 'T1550',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-12',
    directAnswer: 'AADSTS70044 (SessionExpiredDueToSignInFrequency) means an interactive Entra ID browser session expired or became invalid due to Conditional Access Sign-In Frequency max-age enforcement. In DFIR triage, inspect foreign IPs triggering AADSTS70044 for stolen ESTSAUTH cookies timing out at policy boundaries, and rule out missing federated LastPasswordChangeTimestamp attributes causing premature user prompts.',
    intro: [
      'When Conditional Access enforces Sign-In Frequency (SIF) on browser-based cloud applications, Entra ID caps how long the front-channel session cookie stays honored before forcing fresh interactive login. The moment a browser session exceeds that max-age limit, Microsoft Entra ID writes status.errorCode 70044 into interactive Sign-In logs.',
      'Whereas AADSTS70043 centers on background OAuth refresh-token failures inside non-interactive logs, AADSTS70044 illuminates browser cookie lifetimes directly—making it highly relevant both when tracking stolen AiTM cookies expiring and when troubleshooting unexpected re-authentication storms after AD FS or Okta changes.'
    ],
    deepDive: [
      'Forensic triage focuses on what follows AADSTS70044 under the same sessionId or IP address. A legitimate employee sitting inside the corporate office re-authenticates seamlessly and produces errorCode 0 seconds later. An attacker attempting to replay an expired stolen cookie jar from an external VPS hits 70044 repeatedly without ever completing fresh interactive MFA.',
      'Remember to look backward across the session lifetime window before closing the ticket: a 24-hour SIF cutoff only ends the attacker’s cookie today after allowing unauthorized access during the prior day.'
    ],
    scenario: 'Under an 8-hour CA Sign-In Frequency policy protecting the finance portal, payroll.mgr@contoso-demo.invalid emits four AADSTS70044 failures from 198.51.100.94 running Chrome on Linux with empty deviceId. AuditVane flags AV-006 and highlights an identical sessionId previously used on 203.0.113.12 eight hours earlier—exposing a stolen browser cookie reaching max age before the attacker could pivot further.',
    fieldTable: [
      ['status.errorCode = 70044', 'Session expired under CA max-age rule', 'Check prior active window under same sessionId'],
      ['sessionId', 'Original browser session GUID', 'Pivot backwards to detect cross-IP cookie reuse'],
      ['ipAddress / ASN', 'Network submitting expired browser cookie', 'Foreign VPS vs employee office ISP'],
      ['deviceDetail.isCompliant', 'Managed device state at expiration', 'Unmanaged browser + 70044 elevates triage'],
      ['appliedConditionalAccessPolicies[]', 'SIF policy dictating max age', 'Shows exact timeout window enforced'],
      ['isInteractive = true', 'Front-channel browser session check', 'Primarily surfaced in interactive SigninLogs']
    ],
    comparisonTitle: 'Stolen Cookie Expiry vs. Federated Timestamp Drift (AADSTS70044)',
    comparisonHeaders: ['Pattern', 'Federated Sync Issue (Benign)', 'Stolen Cookie Reaching Max Age'],
    comparisonRows: [
      ['User Scope', 'Dozens of federated staff prompted repeatedly', 'Single user from unrecognized foreign IP'],
      ['Origin IP', 'Trusted office/home corporate egress', 'VPS hosting ASN or anonymized proxy'],
      ['Follow-Up', 'Immediate errorCode 0 (looping again later)', 'Abandoned 70044 retries, no fresh interactive 0'],
      ['Root Fix', 'Sync LastPasswordChangeTimestamp / PwdLastSet', 'Revoke sessions, reset pwd, audit prior window']
    ],
    jsonTitle: 'Entra ID AADSTS70044 Session Max Age JSON Payload',
    jsonSample: '{\n  "id": "signin-70044-a41",\n  "createdDateTime": "2026-12-08T22:15:04Z",\n  "userPrincipalName": "payroll.mgr@contoso-demo.invalid",\n  "appDisplayName": "Finance ERP SSO",\n  "ipAddress": "198.51.100.94",\n  "sessionId": "1122aa33-0000-4000-8000-700440000041",\n  "deviceDetail": { "deviceId": "", "operatingSystem": "Linux", "isCompliant": false },\n  "conditionalAccessStatus": "failure",\n  "status": {\n    "errorCode": 70044,\n    "failureReason": "The session has expired or is invalid due to sign-in frequency checks by conditional access."\n  }\n}',
    jsonWalkthrough: [
      'Trace sessionId 1122aa33-0000-4000-8000-700440000041 across the preceding 8–24 hours inside AuditVane to verify whether a legitimate employee login minted the cookie later replayed from 198.51.100.94.'
    ],
    commandTitle: 'KQL Query Correlating AADSTS70044 With Cross-IP Session Reuse',
    commandSample: '// Spot AADSTS70044 sessions whose original errorCode 0 occurred on a different IP\nlet Exp = SigninLogs | where TimeGenerated > ago(7d) and ResultType == "70044" | project ExpTime=TimeGenerated, ExpIP=IPAddress, UserPrincipalName, SessionId;\nSigninLogs | where TimeGenerated > ago(14d) and ResultType == "0"\n| join kind=inner Exp on SessionId, UserPrincipalName\n| where IPAddress != ExpIP\n| project OrigTime=TimeGenerated, OrigIP=IPAddress, ExpTime, ExpIP, UserPrincipalName, SessionId',
    commandOutputTitle: 'Sample KQL Cross-IP Session Max-Age Alert',
    commandOutputSample: 'OrigTime             OrigIP         ExpTime              ExpIP          UserPrincipalName                SessionId\n--------             ------         -------              -----          -----------------                ---------\n2026-12-08T14:14:52Z 203.0.113.12   2026-12-08T22:15:04Z 198.51.100.94  payroll.mgr@contoso-demo.invalid 1122aa33-0000-4000-8000-700440000041',
    triageSteps: [
      'Load Entra Sign-In JSON exports into AuditVane and filter for errorCode 70044.',
      'Pivot on sessionId to determine whether the cookie jumped IPs or ASNs during its lifetime.',
      'If widespread across federated staff, verify LastPasswordChangeTimestamp sync from AD FS or third-party IdP.',
      'For single-user foreign-IP expirations, reset credentials, revoke sessions, and audit all prior activity under that sessionId.'
    ],
    verificationChecklist: [
      'Audited full pre-expiry window for every cross-IP 70044 session.',
      'Confirmed zero unauthorized inbox rules or file downloads occurred before timeout.',
      'Verified federated password-change timestamp claims sync cleanly.'
    ],
    pitfalls: [
      'Do not mistake 70044 for harmless user timeouts when an external IP replays a cookie stolen hours earlier.',
      'Avoid overly short SIF durations on managed compliant devices, which increase prompt fatigue without adding phishing resistance like FIDO2 or Token Protection.'
    ],
    faqs: [
      { q: 'How does AADSTS70044 differ from AADSTS70043?', a: '70044 marks an expired interactive browser session failing CA Sign-In Frequency, whereas 70043 marks an expired OAuth refresh token failing SIF.' },
      { q: 'Why do federated users see premature AADSTS70044 loops?', a: 'Missing or unsynced password-change timestamp attributes from external IdPs cause Entra to treat session age as stale and force early re-authentication.' },
      { q: 'Does AADSTS70044 prove the attacker never accessed the app?', a: 'No—it only signals the session crossed its max-age cutoff; inspect all preceding events sharing that sessionId or IP.' }
    ],
    relatedSlugs: [
      'aadsts70043-sign-in-frequency-ca-token-logs',
      'aadsts50078-mfa-expired-reauth-entra-logs',
      'estsauthpersistent-cookie-theft-entra-logs'
    ]
  },
  {
    slug: 'aadsts70011-invalid-oauth-scope-abuse-hunting',
    layoutVariant: 'reference',
    seoTitle: 'AADSTS70011 Invalid OAuth Scope Guide',
    title: 'AADSTS70011 Reference: Invalid OAuth Scope Errors & Abuse Hunting in Entra',
    description: 'Analyze AADSTS70011 invalid OAuth scope requests in Entra ID logs to spot over-scoped consent lures, malformed token exchanges, and API recon.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS70011 invalid scope',
    mitreId: 'T1528',
    relatedRules: ['AV-005', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-12',
    directAnswer: 'AADSTS70011 (InvalidScope) means the scope parameter in an OAuth 2.0 or OpenID Connect request is invalid, unrecognized, incorrectly formatted, or unexposed for the target resource. While common when developers misconfigure client credentials without /.default, repeated AADSTS70011 bursts expose attackers probing Graph permissions or deploying broken illicit consent phishing links.',
    intro: [
      'Every OAuth 2.0 request to Microsoft Entra ID declares what permissions it wants inside the scope parameter—such as User.Read, Mail.Read, or api://target/.default. When that string contains typos, unsupported legacy resource syntax, or scopes never exposed by the target API, Entra aborts the request with status.errorCode 70011.',
      'Security analysts pay close attention to 70011 during both OAuth phishing campaigns and post-compromise API testing. Adversaries testing stolen client IDs or crafting consent lures frequently trip 70011 while experimenting with high-privilege Graph scopes or mixing v1 and v2 endpoint syntax.'
    ],
    deepDive: [
      'In service-principal sign-in streams, legitimate apps typically hit 70011 right after a deployment when engineers omit /.default on a client-credentials grant. By contrast, external IPs sweeping multiple employees with AADSTS70011 against unfamiliar appIds reveal flawed consent-phishing campaigns whose lure links crashed before reaching the consent prompt.',
      'Pair AADSTS70011 with AADSTS65001 and AADSTS65004 inside the same time window to uncover broader OAuth phishing activity attempting different scope combinations.'
    ],
    scenario: 'At 15:02 UTC, nine staff members hit AADSTS70011 within 12 minutes clicking a spoofed voicemail link targeting Microsoft Graph with an unverified external appId from 192.0.2.114. Loading Sign-In JSON into AuditVane surfaces AV-005 context; reviewing the campaign reveals the attacker misconfigured the v2 scope delimiter, inadvertently breaking the consent phish and warning SOC early enough to block the sender domain.',
    fieldTable: [
      ['status.errorCode = 70011', 'Invalid or malformed OAuth scope parameter', 'Blocks token request before consent/issuance'],
      ['appId / appDisplayName', 'Client requesting unsupported scope', 'Unverified external appId signals phishing test'],
      ['resourceDisplayName', 'Target API (e.g., Microsoft Graph)', 'High-value API targets signal exfil intent'],
      ['ipAddress / ASN', 'Network firing malformed OAuth call', 'External VPS vs developer CI runner'],
      ['userAgent', 'Browser click vs automated script', 'HTTP libraries reveal automated scope probing'],
      ['isInteractive', 'Interactive link vs daemon flow', 'Multi-user interactive hits indicate phish wave']
    ],
    comparisonTitle: 'Developer Scope Bug vs. Broken Consent Phish (AADSTS70011)',
    comparisonHeaders: ['Signal', 'CI / Developer Bug', 'Malformed Phish / Scope Recon'],
    comparisonRows: [
      ['Affected Callers', 'Single dev account or CI runner IP', 'Multiple unrelated employees or external VPS'],
      ['App Registration', 'Known internal app owned by dev team', 'Unverified generic external app name'],
      ['Typical Error', 'Missing /.default or wrong API URI prefix', 'Probing sensitive Graph mail/file scopes'],
      ['Action', 'Correct scope format in app config', 'Block appId, purge inbound email lure, hunt peers']
    ],
    jsonTitle: 'Entra ID AADSTS70011 Invalid Scope Error JSON',
    jsonSample: '{\n  "id": "signin-70011-b42",\n  "createdDateTime": "2026-12-08T15:02:39Z",\n  "userPrincipalName": "sales.03@contoso-demo.invalid",\n  "appDisplayName": "Cloud Voicemail Relay",\n  "appId": "12121212-3434-5656-7878-909090909042",\n  "resourceDisplayName": "Microsoft Graph",\n  "ipAddress": "192.0.2.114",\n  "status": {\n    "errorCode": 70011,\n    "failureReason": "The provided value for the input parameter \'scope\' is not valid."\n  }\n}',
    jsonWalkthrough: [
      'Even a typo in the attacker’s OAuth URL becomes a gift to defenders: Cloud Voicemail Relay crashing with 70011 hands SOC the exact appId before anyone grants consent.'
    ],
    commandTitle: 'KQL Hunt for Multi-User AADSTS70011 OAuth Lure Waves',
    commandSample: '// Group invalid-scope errors by external appId affecting multiple users\nSigninLogs\n| where TimeGenerated > ago(14d) and ResultType == "70011"\n| summarize Users=dcount(UserPrincipalName), Hits=count(), IPs=make_set(IPAddress, 5) by AppDisplayName, AppId, ResourceDisplayName\n| where Users >= 3\n| order by Users desc',
    commandOutputTitle: 'Sample KQL Multi-User 70011 Summary',
    commandOutputSample: 'AppDisplayName        AppId                                ResourceDisplayName Users Hits\n--------------        -----                                ------------------- ----- ----\nCloud Voicemail Relay 12121212-3434-5656-7878-909090909042 Microsoft Graph     9     12',
    triageSteps: [
      'Load Entra Sign-In JSON exports into AuditVane and group 70011 hits by appId and targeted user count.',
      'Pivot on any unfamiliar appId across AuditLogs and SigninLogs to see if a fixed version of the lure later succeeded (AV-005).',
      'Quarantine matching phishing messages and block the publisher appId in Enterprise Applications.',
      'Confirm standard users cannot consent to high-risk delegated Graph permissions.'
    ],
    verificationChecklist: [
      'Verified zero fixed-scope follow-up requests granted Consent to application.',
      'Purged inbound lure emails sending employees to the failing appId.',
      'Confirmed internal developer tickets accounted for single-app CI 70011 noise.'
    ],
    pitfalls: [
      'Remember that attackers who hit 70011 during early testing often fix the scope string minutes later and resend—check trailing errorCode 0 and 65001 events for the same appId.',
      'Mixing Azure AD v1 resource syntax with v2 scope endpoints causes frequent benign developer 70011 noise.'
    ],
    faqs: [
      { q: 'Does AADSTS70011 indicate an app obtained access tokens?', a: 'No—Entra rejects the malformed or unexposed scope before rendering consent or issuing tokens.' },
      { q: 'Why do developers commonly see AADSTS70011?', a: 'Client-credentials flows on v2 endpoints require the /.default scope suffix; omitting it or mistyping space-delimited Graph scopes triggers 70011.' },
      { q: 'Should SOC teams pivot on 70011 appIds?', a: 'Yes—any unfamiliar multi-user appId failing 70011 should be swept across AuditLogs for subsequent successful OAuth grants once fixed.' }
    ],
    relatedSlugs: [
      'aadsts65001-oauth-consent-missing-entra-logs',
      'aadsts65004-user-declined-oauth-consent-logs',
      'aadsts9002313-malformed-oauth-request-entra'
    ]
  },
  {
    slug: 'aadsts70016-device-code-pending-polling-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'AADSTS70016 Device Code Polling Guide',
    title: 'AADSTS70016 Walkthrough: Hunting Device Code Pending Polling in Entra Logs',
    description: 'Detect AADSTS70016 authorization-pending polling storms in Entra ID logs to stop Device Code phishing campaigns before victims complete login.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS70016 device code pending',
    mitreId: 'T1528',
    relatedRules: ['AV-003', 'AV-006'],
    readTime: '7 min read',
    published: '2026-12-09',
    updated: '2026-12-13',
    directAnswer: 'AADSTS70016 (AuthorizationPending) indicates an OAuth 2.0 Device Code Flow client is actively polling the Entra ID token endpoint while awaiting a user to finish entering the code at microsoft.com/devicelogin. Rapid polling bursts from foreign VPS IPs or scripted User-Agents expose live Device Code phishing campaigns—often giving SOC minutes to intervene before errorCode 0 issues.',
    intro: [
      'Device Code Flow lets input-constrained devices (conference room displays, smart TVs, headless CLI tools) authenticate via a separate browser using an 8-character code. While waiting for the human to complete sign-in inside the browser, the requesting client polls login.microsoftonline.com repeatedly every few seconds—generating streams of status.errorCode 70016.',
      'In modern Microsoft 365 phishing, adversaries abuse Device Code Flow to sidestep AiTM proxy infrastructure completely. Monitoring AADSTS70016 polling bursts catches the attack while it is still waiting on the victim—before tokens are ever handed over.'
    ],
    deepDive: [
      'Because the device-code polling call comes directly from the attacker’s infrastructure before a user identifies themselves, many AADSTS70016 rows display blank or generic userPrincipalName fields alongside popular first-party appIds like Microsoft Office, Microsoft Azure CLI, or Microsoft Authentication Broker.',
      'To spot malicious polling cleanly, look at source IP ASN, polling interval regularity (every 5 seconds for up to 15 minutes), and programmatic User-Agents (python-requests, Go-http-client, curl). Immediately afterward, inspect matching appId + IP combinations for errorCode 0 accompanied by originalTransferMethod = deviceCodeFlow.'
    ],
    scenario: 'Over 11 minutes at 14:30 UTC, 198.51.100.205 generates 112 AADSTS70016 events polling the Microsoft Office client ID with userAgent = python-requests/2.32.3. Two minutes later, a single errorCode 0 fires for legal.assist@contoso-demo.invalid showing originalTransferMethod = deviceCodeFlow. Loading the export into AuditVane illuminates AV-003 and AV-006, stopping an active Device Code takeover within minutes.',
    fieldTable: [
      ['status.errorCode = 70016', 'OAuth device code authorization pending', 'Active polling waiting on user code entry'],
      ['originalTransferMethod = deviceCodeFlow', 'Protocol flow identifier', 'Confirms Device Code authentication vector'],
      ['appDisplayName / appId', 'Client ID requested (Office, CLI, etc.)', 'First-party client IDs abused for phishing'],
      ['ipAddress / ASN', 'Network polling token endpoint', 'External VPS polling confirms live phishing kit'],
      ['userAgent', 'Polling script HTTP header', 'python-requests, curl, or Go-http-client'],
      ['createdDateTime cadence', 'Poll frequency (typically ~5s)', 'Steady burst up to 15-minute code lifetime']
    ],
    comparisonTitle: 'Legitimate CLI / TV Sign-In vs. Device Code Phishing (AADSTS70016)',
    comparisonHeaders: ['Indicator', 'IT Engineer / Conference TV', 'Active Device Code Phishing'],
    comparisonRows: [
      ['Polling Origin IP', 'Corporate branch NAT or developer laptop ISP', 'Foreign hosting VPS or anonymized proxy'],
      ['User-Agent', 'Official Azure CLI / Teams Room / SDK UA', 'python-requests, Go-http-client, or curl'],
      ['Volume & Concurrency', 'Single code session by one engineer', 'Dozens of overlapping codes across many IPs'],
      ['Follow-Up', 'Expected engineer errorCode 0 on same IP', 'Unrelated victim IP finishes login -> token stolen']
    ],
    jsonTitle: 'Entra ID AADSTS70016 Device Code Polling JSON',
    jsonSample: '{\n  "id": "signin-70016-c43",\n  "createdDateTime": "2026-12-09T14:30:15Z",\n  "userPrincipalName": "",\n  "appDisplayName": "Microsoft Office",\n  "ipAddress": "198.51.100.205",\n  "userAgent": "python-requests/2.32.3",\n  "authenticationProtocol": "deviceCode",\n  "conditionalAccessStatus": "notApplied",\n  "status": {\n    "errorCode": 70016,\n    "failureReason": "OAuth 2.0 device flow error. Authorization is pending. Continue polling."\n  }\n}',
    jsonWalkthrough: [
      'A blank userPrincipalName does NOT mean harmless noise: python-requests/2.32.3 polling Microsoft Office on authenticationProtocol = deviceCode is the hallmark signature of an automated Device Code phishing listener.'
    ],
    commandTitle: 'KQL Hunt for Device Code Polling & Completed Takeovers (70016 -> 0)',
    commandSample: '// Spot polling IPs emitting 70016 bursts and link to any resulting deviceCodeFlow successes\nlet Pollers = SigninLogs | where TimeGenerated > ago(7d) and ResultType == "70016" | summarize Polls=count() by IPAddress, UserAgent, AppDisplayName | where Polls >= 10;\nunion Pollers,\n(SigninLogs | where TimeGenerated > ago(7d) and OriginalTransferMethod == "deviceCodeFlow" and ResultType == "0" | project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, RiskLevelDuringSignIn)',
    commandOutputTitle: 'Sample KQL Polling Summary & Completion Alert',
    commandOutputSample: 'IPAddress       UserAgent              AppDisplayName   Polls  UserPrincipalName\n---------       ---------              --------------   -----  -----------------\n198.51.100.205  python-requests/2.32.3 Microsoft Office 112    (pending -> legal.assist@contoso-demo.invalid)',
    triageSteps: [
      'Export both interactive and non-interactive Sign-In JSON logs into AuditVane and review AV-003 hits.',
      'Isolate external VPS IPs polling AADSTS70016 rapidly on Microsoft Office, Azure CLI, or Graph PowerShell IDs.',
      'Search immediately for any errorCode 0 event tagged originalTransferMethod = deviceCodeFlow in the same 30-minute window.',
      'Deploy Conditional Access blocking Device Code Flow authentication flow tenant-wide (except tightly scoped conference-room devices).'
    ],
    verificationChecklist: [
      'Revoked sessions and rotated passwords for any victim completing deviceCodeFlow.',
      'Audited Exchange rules (AV-001) and MFA changes (AV-004) post-issuance.',
      'Enabled Conditional Access policy blocking Authentication Flow: Device Code Flow.'
    ],
    pitfalls: [
      'Remember that the victim enters the device code from their own home/office IP while the attacker polls from a foreign VPS—so correlate timestamps and appIds, not just identical IPs.',
      'Entra’s Device Code Flow Conditional Access control is now available natively; leaving it unset creates an easy MFA-bypass phishing path.'
    ],
    faqs: [
      { q: 'Why is userPrincipalName often blank on AADSTS70016 logs?', a: 'Until the victim enters the code and completes authentication in their browser, Entra does not yet know which user account corresponds to the polling device code.' },
      { q: 'How long can an attacker keep polling AADSTS70016?', a: 'Standard Microsoft Entra device codes remain valid for 15 minutes before expiring.' },
      { q: 'How do I block Device Code phishing permanently?', a: 'Create a Conditional Access policy targeting Conditions -> Authentication flows -> Device code flow with Grant = Block, excluding only explicitly managed meeting-room hardware.' }
    ],
    relatedSlugs: [
      'originaltransfermethod-device-code-qr-logs',
      'device-code-phishing-detection-in-entra-id-sign-in-logs',
      'aadsts50199-cmsi-interrupt-aitm-correlation'
    ]
  },
  {
    slug: 'aadsts9002313-malformed-oauth-request-entra',
    layoutVariant: 'hunting',
    seoTitle: 'AADSTS9002313 Malformed OAuth Log Guide',
    title: 'AADSTS9002313 Hunting: Malformed OAuth & Auth Requests in Entra ID Logs',
    description: 'Hunt AADSTS9002313 invalid request errors in Entra ID sign-in logs to catch broken phishing scripts, credential-stuffing bots, and protocol fuzzing.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS9002313 invalid request',
    mitreId: 'T1595',
    relatedRules: ['AV-003', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-09',
    updated: '2026-12-13',
    directAnswer: 'AADSTS9002313 (InvalidRequest) indicates an HTTP request sent to a Microsoft Entra ID authentication or token endpoint was syntactically malformed or missed mandatory OAuth/OIDC parameters. In SOC hunting, external bursts of AADSTS9002313 reveal crude password-spray bots, broken AiTM proxy configurations, or automated endpoint fuzzing probing your tenant prior to valid attacks.',
    intro: [
      'Microsoft Entra ID’s Security Token Service parses every authorize, token, and WS-Trust message strictly. Whenever a caller submits truncated form fields, wrong grant types, broken URL encoding, or stale API parameters, Entra rejects the call immediately with status.errorCode 9002313.',
      'Individually, a single 9002313 row might just be a clipped bookmark or buggy SDK build. At scale—especially paired with scripted User-Agents like curl, Go-http-client, or Python—clusters of 9002313 mark noisy reconnaissance scripts and broken custom phishing tooling hitting your tenant.'
    ],
    deepDive: [
      'Always evaluate whether the same source IP or autonomous system number graduated from 9002313 errors into well-formed AADSTS50126, AADSTS50074, or errorCode 0 requests minutes later. Adversaries debugging custom OAuth or spray scripts often generate a burst of malformed 9002313 records before fixing their payload syntax.',
      'Because malformed requests often halt before user identification completes, pivot heavily by IPAddress, AutonomousSystemNumber, and UserAgent rather than UserPrincipalName.'
    ],
    scenario: 'At 02:05 UTC, 203.0.113.144 generates 31 AADSTS9002313 responses in four minutes using Go-http-client/2.0, followed at 02:11 UTC by 140 clean AADSTS50126 spray attempts against real staff. AuditVane surfaces AV-003 and AV-006 anomalies, letting SOC trace the bot’s debugging phase straight into the spray wave.',
    fieldTable: [
      ['status.errorCode = 9002313', 'Malformed or missing auth request parameter', 'Spikes expose broken scripts or endpoint fuzzing'],
      ['ipAddress / ASN', 'Network submitting malformed requests', 'Pivot same IP for follow-up 50126/50074 waves'],
      ['userAgent', 'Client HTTP library or browser', 'Go-http-client, curl, python-requests'],
      ['clientAppUsed', 'Target protocol surface probed', 'Other clients/Browser indicates spray tooling'],
      ['createdDateTime burst', 'Clustering of syntax failures', '30+ misses in minutes signals automated scanner'],
      ['appDisplayName', 'Target service or blank on early abort', 'Indicates endpoint targeted by malformed call']
    ],
    comparisonTitle: 'SDK Config Glitch vs. Scripted Endpoint Fuzzing (AADSTS9002313)',
    comparisonHeaders: ['Factor', 'Broken App / SDK Integration', 'Bot Debugging / Auth Fuzzing'],
    comparisonRows: [
      ['Source IP', 'Known corporate app server or dev laptop', 'External hosting VPS or rotating proxy pool'],
      ['User-Agent', 'Consistent MSAL / enterprise browser UA', 'Raw curl, python-requests, Go-http-client'],
      ['Follow-Up Errors', 'Steady repeating error until developer patches', 'Transitions into 50034 / 50126 / 50074 bursts'],
      ['Remediation', 'Capture network trace & fix OAuth param', 'Inspect/block IP & sweep tenant for valid hits']
    ],
    jsonTitle: 'Entra ID AADSTS9002313 Malformed Request JSON',
    jsonSample: '{\n  "id": "signin-9002313-d44",\n  "createdDateTime": "2026-12-09T02:05:17Z",\n  "userPrincipalName": "",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "203.0.113.144",\n  "userAgent": "Go-http-client/2.0",\n  "clientAppUsed": "Other clients",\n  "status": {\n    "errorCode": 9002313,\n    "failureReason": "Invalid request. Request is malformed or invalid."\n  }\n}',
    jsonWalkthrough: [
      'Even with empty userPrincipalName, Go-http-client/2.0 hitting Other clients with 9002313 gives SOC a sharp IP pivot before the operator corrects their script and launches sprays.'
    ],
    commandTitle: 'KQL Hunt Pivoting From 9002313 Fuzzing to Active Attacks',
    commandSample: '// Find IPs generating 9002313 bursts and check if they later hit real credentials\nlet FuzzIPs = SigninLogs | where TimeGenerated > ago(7d) and ResultType == "9002313" | summarize BadReq=count() by IPAddress | where BadReq >= 10 | project IPAddress;\nSigninLogs | where TimeGenerated > ago(7d) and IPAddress in (FuzzIPs)\n| summarize BadReq=countif(ResultType=="9002313"), Spray=countif(ResultType=="50126"), ValidHit=countif(ResultType in ("50074","50076","0")) by IPAddress\n| order by ValidHit desc, Spray desc',
    commandOutputTitle: 'Sample KQL Fuzz-to-Spray Correlation',
    commandOutputSample: 'IPAddress       BadReq Spray ValidHit\n---------       ------ ----- --------\n203.0.113.144   31     140   0',
    triageSteps: [
      'Load Entra Sign-In JSON exports into AuditVane and flag scripted User-Agents (AV-003) paired with 9002313.',
      'Pivot on every bursting IP across the following 24 hours for 50034, 50126, 50074, or errorCode 0.',
      'Verify internal app integrations if 9002313 originates strictly from known corporate servers.',
      'Avoid returning diagnostic clues publicly on custom login pages.'
    ],
    verificationChecklist: [
      'Verified bursting external 9002313 IPs did not land any valid-password hits afterward.',
      'Confirmed internal dev teams resolved legitimate malformed SDK requests.',
      'Documented noisy external scanner IPs.'
    ],
    pitfalls: [
      'Because 9002313 does not log the raw rejected POST body for privacy/security reasons, analysts must rely on IP, User-Agent, and adjacent error transitions.',
      'Broken browser bookmarks or expired SSO redirects occasionally emit isolated 9002313 events on regular users.'
    ],
    faqs: [
      { q: 'Does AADSTS9002313 expose sensitive credential data?', a: 'No—Entra rejected the malformed syntax before processing or logging any submitted credential payload.' },
      { q: 'Why do attackers cause AADSTS9002313?', a: 'Automated scanners fuzzing endpoints, poorly formatted credential-stuffing bots, or custom phishing proxies missing required OAuth parameters routinely hit 9002313.' },
      { q: 'How should developers troubleshoot legitimate 9002313 errors?', a: 'Inspect client-side browser DevTools or SDK traces to check missing grant_type, malformed redirect URIs, or incorrect HTTP Content-Type encoding.' }
    ],
    relatedSlugs: [
      'aadsts900561-endpoint-post-error-entra-logs',
      'aadsts70011-invalid-oauth-scope-abuse-hunting',
      'aadsts50126-invalid-credentials-spray-hunting'
    ]
  },
  {
    slug: 'aadsts900561-endpoint-post-error-entra-logs',
    layoutVariant: 'playbook',
    seoTitle: 'AADSTS900561 POST Only Endpoint Guide',
    title: 'AADSTS900561 Forensics: GET vs. POST Auth Endpoint Errors in Entra ID Logs',
    description: 'Diagnose AADSTS900561 POST-only endpoint errors in Entra ID sign-in logs to distinguish stale browser caches from crawler bots and broken proxy links.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS900561 endpoint expects POST',
    mitreId: 'T1595',
    relatedRules: ['AV-006', 'AV-003'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-14',
    directAnswer: 'AADSTS900561 indicates a client sent an HTTP GET request to a Microsoft Entra ID authentication endpoint that accepts only HTTP POST or OPTIONS methods. Everyday causes include bookmarked SSO redirect URLs, strict browser cookie blocking, and Office desktop glitches—while external clusters from crawlers or proxies reveal bots scraping phishing links or replaying URLs improperly.',
    intro: [
      'Most interactive SAML and OAuth logout/assertion endpoints on login.microsoftonline.com strictly require HTTP POST payloads carrying form-encoded tokens. Whenever a user navigates directly via a GET request—clicking a saved bookmark, refreshing an expired callback, or letting an email link-scanner pre-fetch a link—Entra replies with status.errorCode 900561.',
      'For incident responders, AADSTS900561 rarely signals an exploit by itself, yet it serves as a practical artifact for spotting two phenomena: automated URL scanners or proxy misconfigurations touching SSO endpoints, and widespread client-side cookie/extension conflicts disrupting legitimate employee login.'
    ],
    deepDive: [
      'Check User-Agent and IP diversity immediately on any 900561 spike. A sudden wave across 50 corporate Edge users points to a GPO cookie-blocking change or browser extension update breaking SAML POST redirects. Isolated hits from external hosting ASNs running curl, python-requests, or headless crawlers point to automated bots dereferencing auth redirect URLs.',
      'In AiTM forensics, victims occasionally stumble into 900561 right when a reverse proxy mishandles method preservation or when a user copies a mid-login URL out of a phishing tab into a fresh browser window.'
    ],
    scenario: 'After an email gateway update, IT sees 24 AADSTS900561 hits within one hour from 192.0.2.215 carrying curl-like link-rewriter User-Agents pre-fetching SSO links inside inbound messages. Separately, AuditVane flags one foreign VPS IP (198.51.100.119) hitting 900561 followed by 50089 on exec.01@contoso-demo.invalid—prompting IR to inspect the original phishing lure before clearing the rest as benign gateway noise.',
    fieldTable: [
      ['status.errorCode = 900561', 'POST-only endpoint received HTTP GET', 'Bookmarked callback, cookie block, or bot fetch'],
      ['userAgent', 'Browser vs crawler/scanner header', 'Identifies gateway prefetch bots vs Edge/Chrome'],
      ['ipAddress / ASN', 'Caller issuing malformed GET', 'Separates internal fleet from external proxy'],
      ['appDisplayName', 'SAML/OIDC app experiencing method error', 'Pinpoints broken SSO redirect or phishing target'],
      ['isInteractive = true', 'Front-channel browser/crawler hit', 'Logged under interactive SigninLogs'],
      ['correlationId / adjacent code', 'Preceding or trailing 50089/50140', 'Links broken method swap to AiTM relay']
    ],
    comparisonTitle: 'Browser Cookie Glitch vs. Bot / Proxy GET Hit (AADSTS900561)',
    comparisonHeaders: ['Signal', 'Corporate Browser / Office Issue', 'External Crawler / Broken Proxy'],
    comparisonRows: [
      ['Origin IP', 'Internal office NAT or employee ISP', 'External VPS, sandbox, or proxy node'],
      ['User Scope', 'Fleet-wide after GPO/extension update', 'Single targeted exec or unauthenticated bot'],
      ['User-Agent', 'Standard managed Edge, Chrome, or Word', 'curl, python-requests, link-scanner agent'],
      ['Fix', 'Clear cookies / check third-party cookie policy', 'Inspect adjacent 50089/50140/0 for phishing']
    ],
    jsonTitle: 'Entra ID AADSTS900561 GET-on-POST Endpoint JSON',
    jsonSample: '{\n  "id": "signin-900561-e45",\n  "createdDateTime": "2026-12-10T10:19:52Z",\n  "userPrincipalName": "exec.01@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "198.51.100.119",\n  "userAgent": "python-requests/2.32.3",\n  "status": {\n    "errorCode": 900561,\n    "failureReason": "The endpoint only accepts POST, OPTIONS requests. Received a GET request."\n  }\n}',
    jsonWalkthrough: [
      'Normal Edge users hit 900561 after clearing cookies or bookmarking SAML callbacks—python-requests/2.32.3 from 198.51.100.119 indicates an automated tool probing an auth callback directly.'
    ],
    commandTitle: 'KQL Hunt Separating Fleet Browser Glitches From Scripted 900561 Hits',
    commandSample: '// Highlight scripted or risky AADSTS900561 hits rather than routine browser bookmarks\nSigninLogs\n| where TimeGenerated > ago(7d) and ResultType == "900561"\n| where UserAgent has_any ("python", "curl", "axios", "go-http", "Headless") or RiskLevelDuringSignIn in ("medium", "high")\n| project TimeGenerated, UserPrincipalName, IPAddress, UserAgent, AppDisplayName\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Scripted 900561 Queue',
    commandOutputSample: 'TimeGenerated        UserPrincipalName             IPAddress       UserAgent              AppDisplayName\n-------------        -----------------             ---------       ---------              --------------\n2026-12-10T10:19:52Z exec.01@contoso-demo.invalid  198.51.100.119  python-requests/2.32.3 Office 365 Exchange Online',
    triageSteps: [
      'Load Entra Sign-In JSON exports into AuditVane and filter 900561 paired with AV-003 User-Agents.',
      'Check if the same user experienced 50089, 50140, or high-risk errorCode 0 logins within 15 minutes.',
      'If widespread among corporate users, audit third-party cookie restrictions and browser extensions targeting login.microsoftonline.com.',
      'Clear cache or test InPrivate mode for isolated legitimate employee bookmarks.'
    ],
    verificationChecklist: [
      'Verified no follow-up AiTM errorCode 0 session originated from external 900561 IPs.',
      'Confirmed security email scanners are not unnecessarily blocking SSO workflows.',
      'Remediated browser cache/policy conflicts for affected internal users.'
    ],
    pitfalls: [
      'Never alert on raw 900561 counts globally—browser Back-button clicks and bookmarks generate steady daily background noise.',
      'Remember Office desktop apps sometimes emit 900561 when local WebView cache corrupts; run Online Repair only after ruling out suspicious network origins.'
    ],
    faqs: [
      { q: 'Does AADSTS900561 represent an active credential breach?', a: 'Rarely by itself—it rejects an improper HTTP GET method before authentication completes. Escalate only when paired with foreign IPs, scripted UAs, or adjacent AiTM indicators.' },
      { q: 'Why do employees hit 900561 after bookmarking Office 365?', a: 'Bookmarking an intermediate SAML/OAuth callback URL instead of the app home URL causes the browser to replay a GET request to a POST-only endpoint.' },
      { q: 'How do browser cookie settings trigger 900561?', a: 'Overly strict third-party cookie or tracking-prevention policies can strip form/session state during federated redirects, breaking the expected POST submission.' }
    ],
    relatedSlugs: [
      'aadsts9002313-malformed-oauth-request-entra',
      'aadsts50089-flow-token-expired-entra-forensics',
      'hunting-tycoon-2fa-aitm-entra-sign-in-logs'
    ]
  },
  {
    slug: 'hunting-tycoon-2fa-aitm-entra-sign-in-logs',
    layoutVariant: 'reference',
    seoTitle: 'Hunting Tycoon 2FA in Entra Sign-In Logs',
    title: 'Hunting Tycoon 2FA AiTM Signatures in Microsoft Entra ID Sign-In Logs',
    description: 'Detect Tycoon 2FA Adversary-in-the-Middle phishing in Entra ID logs via Axios/Node user-agents, proxy ASNs, session jumps, and My Sign-Ins pivots.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'Tycoon 2FA Entra sign-in logs',
    mitreId: 'T1557',
    relatedRules: ['AV-003', 'AV-004', 'AV-006', 'AV-009'],
    readTime: '8 min read',
    published: '2026-12-10',
    updated: '2026-12-14',
    directAnswer: 'Tycoon 2FA is a widely used Adversary-in-the-Middle phishing-as-a-service kit that proxies live Microsoft 365 logins to harvest credentials and MFA session cookies. In Entra ID logs, spot Tycoon 2FA by correlating scripted HTTP client user-agents (such as Axios or Node clients), unfamiliar proxy/VPS ASNs, rapid IP/device shifts within a session, and immediate My Sign-Ins MFA registrations.',
    intro: [
      'Among modern Microsoft 365 phishing-as-a-service platforms, Tycoon 2FA stands out for frequent updates, anti-bot obfuscation, and rapid deployment behind legitimate cloud services. Because victims genuinely complete push or TOTP MFA through the live proxy, Entra Sign-In dashboards routinely show conditionalAccessStatus = success and errorCode = 0.',
      'Defenders hunting Tycoon 2FA therefore skip brittle domain blocklists and pivot straight into behavioral Entra ID telemetry: spotting proxy-relay artifacts inside User-Agent strings, hosting ASNs, sessionId continuity across networks, and post-login persistence bursts.'
    ],
    deepDive: [
      'Public defensive telemetry has repeatedly observed Tycoon 2FA backend flows leaking programmatic HTTP library headers (notably Axios or Node.js/undici variants) alongside unusual device-detail mismatches when proxying logins or replaying harvested session cookies. Rather than relying on a single static version string—since operators rotate headers frequently—pair rare HTTP-library UAs with IP ASN anomalies and elevated Identity Protection risk scores.',
      'After session capture completes, watch for rapid transitions into Outlook Web, SharePoint, or My Sign-Ins (`User registered security info`), often from a second residential proxy IP sharing the exact same sessionId.'
    ],
    scenario: 'At 13:12 UTC, an HR specialist (hr.spec@contoso-demo.invalid) completes MFA via an unseen VPS IP (198.51.100.172) while Sign-In JSON logs userAgent = axios/1.6.8 alongside riskLevelDuringSignIn = high. Two minutes later, the identical sessionId jumps to 203.0.113.201 accessing My Sign-Ins and registering a new Authenticator app. Loading Entra JSON exports into AuditVane lights up AV-003, AV-004, AV-006, and AV-009 simultaneously.',
    fieldTable: [
      ['userAgent (Axios / Node / rare)', 'Programmatic HTTP relay artifact', 'High-confidence proxy signal (AuditVane AV-003)'],
      ['sessionId across 2+ IPs/ASNs', 'Identical session reused on proxy + buyer', 'Smoking-gun proof of cookie replay (AV-009)'],
      ['riskLevelDuringSignIn = high', 'Identity Protection anomaly score', 'Frequently tags anonymizedIPAddress / unfamiliar'],
      ['appDisplayName = My Sign-Ins', 'Security-info portal opened post-auth', 'Precedes rogue MFA persistence (AV-004)'],
      ['deviceDetail.isCompliant = false', 'Unmanaged browser or headless VM', 'Contrasts with corporate managed laptop'],
      ['status.errorCode = 0 after 50074/50076', 'Victim completed relayed MFA prompt', 'Do not ignore success status during AiTM hunts']
    ],
    comparisonTitle: 'Corporate Managed Sign-In vs. Tycoon 2FA Reverse-Proxy Session',
    comparisonHeaders: ['Telemetry Field', 'Normal Employee Session', 'Tycoon 2FA AiTM Session'],
    comparisonRows: [
      ['User-Agent', 'Current managed Edge/Chrome/Safari', 'Axios/Node/sparse UA or rapid header mismatch'],
      ['Network / ASN', 'Corporate NAT or local home ISP', 'VPS hosting, CDN relay, or residential proxy'],
      ['Session Continuity', 'One IP/ASN throughout login & app launch', 'Same sessionId crosses unrelated countries/ASNs'],
      ['Immediate Post-Login', 'Direct to Teams, Mail, or SharePoint work', 'My Sign-Ins MFA enrollment + inbox rules (AV-001)']
    ],
    jsonTitle: 'Representative Tycoon 2FA AiTM Entra Sign-In JSON',
    jsonSample: '{\n  "id": "signin-tycoon-f46",\n  "createdDateTime": "2026-12-10T13:12:41Z",\n  "userPrincipalName": "hr.spec@contoso-demo.invalid",\n  "appDisplayName": "My Sign-Ins",\n  "ipAddress": "198.51.100.172",\n  "userAgent": "axios/1.6.8",\n  "sessionId": "aa99bb88-0000-4000-8000-000000000046",\n  "conditionalAccessStatus": "success",\n  "riskLevelDuringSignIn": "high",\n  "deviceDetail": { "deviceId": "", "isCompliant": false, "isManaged": false },\n  "status": { "errorCode": 0 }\n}',
    jsonWalkthrough: [
      'A successful errorCode 0 and conditionalAccessStatus = success can hide a complete takeover—here axios/1.6.8, empty deviceId, high risk, and My Sign-Ins expose the Tycoon 2FA proxy unmistakably.'
    ],
    commandTitle: 'KQL Hunt for Tycoon 2FA Proxy & Cookie-Replay Behavior',
    commandSample: '// Hunt scripted UAs, risky successes, and sessionId IP hops\nSigninLogs\n| where TimeGenerated > ago(14d) and ResultType == "0"\n| where UserAgent has_any ("axios", "undici", "node-fetch", "python-requests") or RiskLevelDuringSignIn == "high"\n| summarize IPs=make_set(IPAddress, 6), Apps=make_set(AppDisplayName, 6), UAs=make_set(UserAgent, 4) by UserPrincipalName, SessionId\n| where array_length(IPs) >= 2 or UAs has_any ("axios", "undici")',
    commandOutputTitle: 'Sample KQL Tycoon 2FA Session Hit',
    commandOutputSample: 'UserPrincipalName           SessionId                            IPs                                Apps\n-----------------           ---------                            ---                                ----\nhr.spec@contoso-demo.invalid aa99bb88-0000-4000-8000-000000000046 ["198.51.100.172","203.0.113.201"] ["OfficeHome","My Sign-Ins"]',
    triageSteps: [
      'Export interactive Sign-Ins, non-interactive Sign-Ins, Directory Audits, and Purview UAL CSV into AuditVane.',
      'Check AV-003 (scripted UAs), AV-004 (MFA changes), AV-006 (risky sign-ins), and AV-009 (geo-velocity) together.',
      'Execute Revoke-MgUserSignInSession and reset credentials immediately—never rely on password reset alone.',
      'Purge rogue MFA methods, review Exchange rules (AV-001) and OAuth consents (AV-005), and enforce FIDO2/Passkeys.'
    ],
    verificationChecklist: [
      'All stolen sessions invalidated and confirmed rejected via 50133/50173.',
      'Removed attacker-registered MFA devices and OAuth consents.',
      'Evaluated Phishing-Resistant MFA Authentication Strengths and compliant-device CA.'
    ],
    pitfalls: [
      'Never build detections solely around one exact Axios version string—operators spoof or update user-agents rapidly; always layer ASN, risk, device compliance, and sessionId hops.',
      'Do not trust green conditionalAccessStatus = success dashboards during AiTM triage.'
    ],
    faqs: [
      { q: 'Why does Tycoon 2FA bypass push and TOTP MFA?', a: 'Because the victim authenticates live through the reverse proxy, Microsoft receives a genuine MFA approval and issues real session cookies straight back through the attacker’s server.' },
      { q: 'What stops Tycoon 2FA reliably?', a: 'Phishing-resistant MFA (FIDO2 passkeys or Windows Hello for Business) cryptographically binds authentication to login.microsoftonline.com, defeating reverse-proxy origin spoofing.' },
      { q: 'Which AuditVane rules fire on Tycoon 2FA logs?', a: 'Typically AV-003 (HTTP-library User-Agents), AV-004 (My Sign-Ins MFA registrations), AV-006 (high-risk sign-ins), and AV-009 (multi-IP/country hops).' }
    ],
    relatedSlugs: [
      'hunting-mamba-2fa-aitm-entra-sign-in-logs',
      'hunting-sneaky-2fa-reverse-proxy-entra-logs',
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs'
    ]
  },
  {
    slug: 'hunting-mamba-2fa-aitm-entra-sign-in-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'Hunting Mamba 2FA in Entra Sign-In Logs',
    title: 'Hunting Mamba 2FA AiTM Indicators in Microsoft Entra ID Sign-In Logs',
    description: 'Detect Mamba 2FA AiTM phishing compromises in Entra ID sign-in logs using proxy-relay anomalies, user-agent discrepancies, and post-auth MFA shifts.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'Mamba 2FA Entra sign-in logs',
    mitreId: 'T1557',
    relatedRules: ['AV-003', 'AV-004', 'AV-006', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-11',
    updated: '2026-12-15',
    directAnswer: 'Mamba 2FA is an Adversary-in-the-Middle phishing toolkit that relays user credentials and MFA challenges in real time while mimicking victim browser headers to reduce obvious log anomalies. In Entra ID logs, catch Mamba 2FA via sudden session-to-non-interactive routing shifts, unmanaged hosting ASNs, concurrent dual-IP activity under one sessionId, and immediate security-info or inbox-rule edits.',
    intro: [
      'Unlike older phishing proxies that leaked raw Python or Curl headers on every call, Mamba 2FA dynamically mirrors victim browser User-Agent metadata and uses real-time web relay channels to blend more closely into standard Entra ID login traffic.',
      'That mimicry means naive User-Agent blocklists miss Mamba 2FA completely. Detecting it reliably inside Microsoft Entra ID requires reconstructing behavioral timelines: connecting initial unmanaged proxy logins to subsequent non-interactive token replays, impossible travel hops, and rapid post-authentication persistence.'
    ],
    deepDive: [
      'Focus hunts on three high-signal patterns when User-Agents look superficially legitimate: first, a compliant corporate Windows login immediately followed by an empty-deviceId unmanaged session matching the identical browser string from a foreign VPS ASN; second, non-interactive token refreshes jumping to new countries or residential proxy ASNs right after MFA; and third, rapid hits against My Sign-Ins or Exchange inbox-rule operations (AV-001).',
      'Always examine both interactive SigninLogs and AADNonInteractiveUserSignInLogs together inside AuditVane so silent token reuse following the Mamba 2FA relay cannot hide.'
    ],
    scenario: 'At 15:40 UTC, an operations lead (ops.mgr@contoso-demo.invalid) signs into Outlook normally from 203.0.113.18 with deviceId populated and isCompliant = true. Eight minutes later, an identical Edge User-Agent appears from 192.0.2.166 with blank deviceId, followed by non-interactive Exchange token refreshes and an inbox rule hiding invoice replies. AuditVane links AV-006, AV-009, and AV-001 chronologically—exposing the Mamba 2FA replay despite mirrored browser headers.',
    fieldTable: [
      ['Mirrored UA + blank deviceId', 'Browser string copied without TPM device ID', 'Exposes proxy mimicking victim User-Agent'],
      ['sessionId across 2+ ASNs', 'Dual use by victim + attacker infrastructure', 'Smoking-gun concurrent cookie hijack'],
      ['Non-interactive routing jump', 'Token replay shifts to foreign proxy IP', 'Reveals post-auth cookie theft silently'],
      ['riskLevelAggregated = high', 'Delayed Identity Protection correlation', 'Often updates minutes after clean-looking login'],
      ['My Sign-Ins / MFA change', 'Post-auth persistence pivot', 'Correlates with AuditVane AV-004'],
      ['Inbox rule / MailItemsAccessed', 'Rapid BEC reconnaissance post-relay', 'Correlates with Purview AV-001 / AV-007']
    ],
    comparisonTitle: 'Why Naive UA Hunts Miss Mamba 2FA (Behavioral Indicators)',
    comparisonHeaders: ['Detection Layer', 'Naive Static UA Rule', 'Behavioral Entra + Purview Correlation'],
    comparisonRows: [
      ['User-Agent Check', 'Only flags python/axios -> MISSES mirrored UA', 'Pairs UA with blank deviceId & corporate mismatch'],
      ['Risk Timing', 'Checks real-time riskLevel only', 'Checks delayed riskLevelAggregated & ASN jump'],
      ['Log Streams', 'Interactive SigninLogs only', 'Unions interactive, non-interactive, Audits & UAL'],
      ['Post-Auth Scope', 'Stops at errorCode 0', 'Tracks My Sign-Ins, OAuth grants & inbox rules']
    ],
    jsonTitle: 'Representative Mamba 2FA Mirrored-UA Replay JSON',
    jsonSample: '{\n  "id": "signin-mamba-g47",\n  "createdDateTime": "2026-12-11T15:48:19Z",\n  "userPrincipalName": "ops.mgr@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "192.0.2.166",\n  "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/131.0",\n  "sessionId": "bb88cc77-0000-4000-8000-000000000047",\n  "deviceDetail": { "deviceId": "", "operatingSystem": "Windows10", "isCompliant": false, "isManaged": false },\n  "conditionalAccessStatus": "success",\n  "riskLevelAggregated": "high",\n  "status": { "errorCode": 0 }\n}',
    jsonWalkthrough: [
      'Notice the clean Windows/Edge User-Agent designed to blend in—yet empty deviceId, unmanaged status, foreign IP 192.0.2.166, and riskLevelAggregated = high expose the hijacked session.'
    ],
    commandTitle: 'KQL Hunt for Concurrent Compliant vs. Unmanaged Session Shifts',
    commandSample: '// Detect same UserPrincipalName using compliant device and empty-deviceId foreign IP within 30m\nlet Comp = SigninLogs | where TimeGenerated > ago(7d) and ResultType == "0" and DeviceDetail.isCompliant == true | project CompTime=TimeGenerated, UserPrincipalName, CompIP=IPAddress;\nlet Unm = union SigninLogs, AADNonInteractiveUserSignInLogs | where TimeGenerated > ago(7d) and ResultType == "0" and isempty(DeviceDetail.deviceId) | project UnmTime=TimeGenerated, UserPrincipalName, UnmIP=IPAddress, AppDisplayName, RiskLevelAggregated;\nComp | join kind=inner Unm on UserPrincipalName\n| where CompIP != UnmIP and abs(datetime_diff("minute", UnmTime, CompTime)) <= 30\n| project CompTime, UnmTime, UserPrincipalName, CompIP, UnmIP, AppDisplayName, RiskLevelAggregated',
    commandOutputTitle: 'Sample KQL Dual-Device Hijack Alert',
    commandOutputSample: 'CompTime             UnmTime              UserPrincipalName            CompIP        UnmIP         RiskLevelAggregated\n--------             -------              -----------------            ------        -----         -------------------\n2026-12-11T15:40:02Z 2026-12-11T15:48:19Z ops.mgr@contoso-demo.invalid 203.0.113.18  192.0.2.166   high',
    triageSteps: [
      'Combine Entra interactive, non-interactive, Directory Audits, and Purview UAL exports inside AuditVane.',
      'Compare compliant corporate sessions against simultaneous unmanaged empty-deviceId logins across distinct ASNs.',
      'Execute Revoke-MgUserSignInSession and reset credentials immediately when dual-IP takeover confirms.',
      'Audit Exchange inbox rules (AV-001), MailItemsAccessed (AV-007), and rogue MFA enrollments (AV-004).'
    ],
    verificationChecklist: [
      'Verified both interactive and non-interactive replay sessions terminated cleanly.',
      'Removed any attacker-added MFA methods, OAuth grants, or stealth inbox rules.',
      'Confirmed Token Protection / compliant-device CA coverage across core M365 portals.'
    ],
    pitfalls: [
      'Do not assume a normal Chrome/Edge User-Agent proves a login came from an employee’s laptop—modern AiTM kits intentionally mirror victim headers.',
      'Checking riskLevelDuringSignIn alone misses delayed Identity Protection verdicts written to riskLevelAggregated.'
    ],
    faqs: [
      { q: 'Why is Mamba 2FA harder to catch with User-Agent rules alone?', a: 'Because it dynamically captures and relays the victim’s real browser User-Agent string, masking basic HTTP-library signatures inside Entra logs.' },
      { q: 'What single Entra field best catches mirrored-UA replay?', a: 'deviceDetail.deviceId combined with compliant-device status and IP/ASN mismatch exposes unmanaged proxy replays pretending to be corporate browsers.' },
      { q: 'How do organizations stop Mamba 2FA at authentication?', a: 'Deploy Phishing-Resistant MFA (FIDO2 passkeys or Windows Hello for Business) and enforce compliant-device Conditional Access.' }
    ],
    relatedSlugs: [
      'hunting-tycoon-2fa-aitm-entra-sign-in-logs',
      'hunting-sneaky-2fa-reverse-proxy-entra-logs',
      'primary-refresh-token-prt-and-session-cookie-replay-indicators'
    ]
  },
  {
    slug: 'hunting-sneaky-2fa-reverse-proxy-entra-logs',
    layoutVariant: 'hunting',
    seoTitle: 'Hunting Sneaky 2FA Reverse Proxies Guide',
    title: 'Hunting Sneaky 2FA & Reverse-Proxy AiTM Kits in Entra ID Sign-In Logs',
    description: 'Detect Sneaky 2FA reverse-proxy phishing in Entra ID sign-in logs using Impossible Device Shift correlation, OS flips, and session anomalies.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'Sneaky 2FA Entra sign-in logs',
    mitreId: 'T1557',
    relatedRules: ['AV-003', 'AV-006', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-11',
    updated: '2026-12-15',
    directAnswer: 'Sneaky 2FA is an AiTM phishing-as-a-service kit known in public threat research for causing an Impossible Device Shift inside Entra ID logs—where the exact same authentication flow or correlationId abruptly flips operating system or browser User-Agent between login stages (such as mobile Safari shifting to desktop Edge within minutes).',
    intro: [
      'Every reverse-proxy phishing framework eventually leaves subtle seams where its backend proxy code disagrees with the victim’s real browser. In public threat-intelligence reporting on Sneaky 2FA, one of the cleanest forensic artifacts is an abrupt client-identity transition occurring mid-authentication.',
      'Unlike static IP or domain blocklists that expire within hours, hunting mid-session operating-system and User-Agent discontinuities catches reverse-proxy handoffs reliably regardless of which disposable domain or cloud relay front-ends the lure.'
    ],
    deepDive: [
      'During a normal interactive login, the user starts on one browser engine and OS (for example, Safari on iOS) and completes MFA and token issuance with that exact same browser family. In documented Sneaky 2FA sequences, hardcoded proxy parameters or handoff steps produce a startling shift—reporting one device/OS during initial credential capture and a completely different desktop browser during resumption or token issuance moments later under the same correlationId or short time window.',
      'Correlate distinct OS/browser families grouped by correlationId (and sessionId) inside KQL or AuditVane timelines to flag impossible device switches across your entire tenant automatically.'
    ],
    scenario: 'At 08:21 UTC, a billing coordinator (billing.04@contoso-demo.invalid) starts an interactive Entra flow reporting Mobile Safari on iOS from 198.51.100.55. Forty-five seconds later, under the identical correlationId, token issuance completes claiming Edge on Windows 10 with empty deviceId from 203.0.113.190. AuditVane surfaces AV-006 and AV-009—exposing the Impossible Device Shift hallmark of Sneaky 2FA.',
    fieldTable: [
      ['correlationId with 2+ OS/UAs', 'Client identity flips mid-handshake', 'Impossible Device Shift signature'],
      ['deviceDetail.operatingSystem flip', 'iOS/Android -> Windows/Linux in <10m', 'Strong proxy handoff anomaly'],
      ['deviceDetail.browser flip', 'Safari -> Edge/Chrome mid-login', 'Real browsers never morph mid-auth'],
      ['sessionId across 2+ IPs', 'Different exit IP claims issued cookie', 'Confirms cookie replay post-capture'],
      ['deviceDetail.deviceId = empty', 'Unmanaged origin completing auth', 'No corporate TPM backing claimed Windows OS'],
      ['conditionalAccessStatus = success', 'Victim approved real MFA via proxy', 'Must not skip errorCode 0 during AiTM hunts']
    ],
    comparisonTitle: 'Normal Cross-Device MFA vs. Impossible Device Shift (Sneaky 2FA)',
    comparisonHeaders: ['Stage', 'Normal Phone-Approved Login', 'Sneaky 2FA Impossible Device Shift'],
    comparisonRows: [
      ['Auth Flow CorrelationId', 'Browser stays constant (Edge Win -> Edge Win)', 'Same correlationId flips OS/browser mid-flow'],
      ['MFA Push Device', 'Phone push logged only as auth method, not new UA', 'Sign-In User-Agent itself swaps iOS <-> Windows'],
      ['Elapsed Transition', 'N/A — single browser finishes login', '10 seconds to 10 minutes between OS swaps'],
      ['IP / ASN', 'Single consistent corporate/home ISP', 'Often crosses distinct VPS/proxy ASNs']
    ],
    jsonTitle: 'Representative Sneaky 2FA Impossible Device Shift Pair (Second Event)',
    jsonSample: '{\n  "id": "signin-sneaky-h48",\n  "createdDateTime": "2026-12-11T08:21:49Z",\n  "userPrincipalName": "billing.04@contoso-demo.invalid",\n  "correlationId": "cc77dd88-0000-4000-8000-000000000048",\n  "sessionId": "dd88ee99-0000-4000-8000-000000000048",\n  "ipAddress": "203.0.113.190",\n  "userAgent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/131.0",\n  "deviceDetail": { "deviceId": "", "operatingSystem": "Windows10", "browser": "Edge 131.0", "isCompliant": false },\n  "conditionalAccessStatus": "success",\n  "status": { "errorCode": 0 }\n}',
    jsonWalkthrough: [
      'Matched against the earlier iOS Safari event sharing correlationId cc77dd88-0000-4000-8000-000000000048, the sudden jump to unmanaged Windows Edge exposes the reverse-proxy seam unmistakably.'
    ],
    commandTitle: 'KQL Hunt for Impossible Device Shifts Across Identical CorrelationIds',
    commandSample: '// Flag correlationIds or sessions shifting OS or browser family within 10 minutes\nSigninLogs\n| where TimeGenerated > ago(14d)\n| summarize OSes=make_set(tostring(DeviceDetail.operatingSystem), 4), Browsers=make_set(tostring(DeviceDetail.browser), 4), IPs=make_set(IPAddress, 4), SpanMin=datetime_diff("minute", max(TimeGenerated), min(TimeGenerated)) by UserPrincipalName, CorrelationId\n| where (array_length(OSes) >= 2 or array_length(Browsers) >= 2) and SpanMin <= 10\n| order by SpanMin asc',
    commandOutputTitle: 'Sample KQL Device-Shift Alert Output',
    commandOutputSample: 'UserPrincipalName               CorrelationId                        OSes                  Browsers                  SpanMin\n-----------------               -------------                        ----                  --------                  -------\nbilling.04@contoso-demo.invalid cc77dd88-0000-4000-8000-000000000048 ["iOS","Windows10"]   ["Mobile Safari","Edge"]  1',
    triageSteps: [
      'Export Sign-In JSON logs into AuditVane and group events sharing correlationId or sessionId across rapid intervals.',
      'Confirm whether the OS/browser jump reflects a legitimate broker redirect (e.g., iOS Authenticator Broker) versus impossible web-browser swaps.',
      'Revoke sessions via Revoke-MgUserSignInSession and reset credentials immediately for confirmed shifts.',
      'Audit Directory Audits (AV-004/AV-005) and Purview UAL (AV-001/AV-007) for post-auth persistence.'
    ],
    verificationChecklist: [
      'Verified stolen session tokens died cleanly via 50133/50173.',
      'Audited outbound billing emails and inbox rules after the device-shift timestamp.',
      'Evaluated Phishing-Resistant MFA and compliant-device Conditional Access.'
    ],
    pitfalls: [
      'Some legitimate mobile SSO handoffs (for example, Outlook Mobile calling system Safari/WebView or Intune Company Portal broker) can report OS/browser variations under the same correlationId—always verify IP consistency and broker appDisplayName.',
      'Remember that phishing kits evolve continuously; treat Impossible Device Shift as one layer alongside ASN risk and post-auth monitoring.'
    ],
    faqs: [
      { q: 'What is an Impossible Device Shift in Entra ID logs?', a: 'It occurs when a single authentication correlationId or session switches operating system or browser family mid-flow—such as mobile Safari becoming desktop Edge seconds later—exposing a reverse proxy.' },
      { q: 'Do benign users ever trigger correlationId browser changes?', a: 'Occasionally on mobile devices invoking Authenticator/Company Portal brokers, though those transitions remain on the same OS/IP and involve managed broker apps.' },
      { q: 'What defeats Sneaky 2FA permanently?', a: 'FIDO2 passkeys and Windows Hello for Business bind cryptographic origin checks to Microsoft’s real domain, stopping reverse-proxy relay kits entirely.' }
    ],
    relatedSlugs: [
      'hunting-tycoon-2fa-aitm-entra-sign-in-logs',
      'hunting-mamba-2fa-aitm-entra-sign-in-logs',
      'estsauthpersistent-cookie-theft-entra-logs'
    ]
  },
  {
    slug: 'estsauthpersistent-cookie-theft-entra-logs',
    layoutVariant: 'playbook',
    seoTitle: 'ESTSAUTHPERSISTENT Cookie Theft Guide',
    title: 'ESTSAUTHPERSISTENT Cookie Theft Detection in Entra ID Sign-In Logs',
    description: 'Detect stolen ESTSAUTHPERSISTENT session cookie replay in Entra ID sign-in logs via sessionId hops, non-interactive shifts, and device mismatches.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'ESTSAUTHPERSISTENT cookie theft',
    mitreId: 'T1539',
    relatedRules: ['AV-003', 'AV-006', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-12',
    updated: '2026-12-16',
    directAnswer: 'Microsoft Entra ID does not log raw ESTSAUTHPERSISTENT cookie strings, so defenders detect stolen cookie replay indirectly via behavioral telemetry: identical sessionId GUIDs spanning multiple countries or ASNs, sudden blank-deviceId unmanaged logins claiming previously issued sessions, anomalous User-Agents, and immediate My Sign-Ins or Exchange access skipping fresh MFA prompts.',
    intro: [
      'Whether harvested by an infostealer reading an employee’s local Chrome/Edge profile or intercepted mid-flight by an AiTM reverse proxy after KMSI (AADSTS50140), ESTSAUTHPERSISTENT cookies allow silent persistent access to Microsoft 365 without re-entering passwords or approving MFA.',
      'Crucially, Entra ID Sign-In logs never print cookie values for security reasons. Instead, incident responders spot cookie replay by tracking the session lineage that ESTSAUTHPERSISTENT creates: one sessionId born on a legitimate corporate endpoint suddenly teleporting to a foreign VPS or unmanaged browser.'
    ],
    deepDive: [
      'Differentiate infostealer cookie theft from live AiTM interception cleanly using the birthplace of the sessionId. During live AiTM, the very first errorCode 0 for that sessionId originates on a proxy/VPS IP with an empty deviceId. During endpoint infostealer theft, the sessionId begins completely legitimately on the employee’s compliant office laptop—and hours or days later resumes from a completely different country/ASN with zero fresh MFA step.',
      'Pair Entra Token Protection (which binds eligible tokens cryptographically to the issuing device) with disabled persistent browser sessions on unmanaged devices to neutralize stolen cookies rapidly.'
    ],
    scenario: 'On Monday morning, an engineer (dev.lead@contoso-demo.invalid) signs in legitimately from HQ (203.0.113.22, compliant Windows laptop), issuing sessionId ee11ff22-0000-4000-8000-000000000049. On Wednesday at 03:11 UTC, the exact same sessionId reappears from 198.51.100.240 with empty deviceId and zero fresh MFA prompt—opening SharePoint and Outlook Web. AuditVane links both events under AV-009, exposing local infostealer cookie theft.',
    fieldTable: [
      ['sessionId reused across ASNs', 'Same Entra SSO session on 2nd network', 'Primary indirect proof of stolen cookie replay'],
      ['authenticationDetails = Previously satisfied', 'MFA skipped via existing SSO cookie', 'Shows cookie bypassed interactive MFA challenge'],
      ['deviceDetail.deviceId drop', 'Compliant laptop -> empty unmanaged ID', 'Proves cookie jumped off original device'],
      ['incomingTokenType', 'none/cookie vs primaryRefreshToken', 'Tracks session artifact lineage across apps'],
      ['ipAddress / Geo-velocity', 'Impossible hop in minutes/hours', 'Triggered automatically by AuditVane AV-009'],
      ['EDR infostealer alert', 'Host reading browser Login Data/Cookies', 'Confirms local theft vs network AiTM proxy']
    ],
    comparisonTitle: 'Live AiTM Proxy Theft vs. Endpoint Infostealer Cookie Replay',
    comparisonHeaders: ['Forensic Signal', 'AiTM Reverse Proxy', 'Endpoint Infostealer Theft'],
    comparisonRows: [
      ['Birth IP of sessionId', 'Proxy/VPS ASN from the very first event', 'Employee’s real compliant corporate/home IP'],
      ['Replay Delay', 'Seconds to minutes post-MFA', 'Hours to weeks after malware grabbed browser profile'],
      ['MFA Step at Replay', '50074/50076 -> 0 via proxy relay', 'No MFA prompt ("Previously satisfied" claim)'],
      ['Extra Cleanup Needed', 'Password reset + revoke + rogue MFA check', 'Above PLUS full EDR host wipe/reimage!']
    ],
    jsonTitle: 'Entra ID Replayed Cookie Session JSON Event',
    jsonSample: '{\n  "id": "signin-cookie-i49",\n  "createdDateTime": "2026-12-12T03:11:05Z",\n  "userPrincipalName": "dev.lead@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "sessionId": "ee11ff22-0000-4000-8000-000000000049",\n  "ipAddress": "198.51.100.240",\n  "deviceDetail": { "deviceId": "", "operatingSystem": "Windows10", "isCompliant": false },\n  "authenticationDetails": [\n    { "authenticationMethod": "Previously satisfied", "succeeded": true, "authenticationStepResultDetail": "First factor requirement satisfied by claim in the token" }\n  ],\n  "conditionalAccessStatus": "success",\n  "status": { "errorCode": 0 }\n}',
    jsonWalkthrough: [
      'A foreign unmanaged host carrying "Previously satisfied" inside authenticationDetails while sharing sessionId ee11ff22-0000-4000-8000-000000000049 with HQ’s laptop proves ESTSAUTHPERSISTENT cookie replay.'
    ],
    commandTitle: 'KQL Hunt for SessionIds Teleporting Across Countries or ASNs',
    commandSample: '// Catch identical SessionId values operating across 2+ distinct countries or ASNs\nSigninLogs\n| where TimeGenerated > ago(14d) and ResultType == "0" and isnotempty(SessionId)\n| summarize DistinctASNs=dcount(AutonomousSystemNumber), Countries=make_set(tostring(LocationDetails.countryOrRegion), 5), IPs=make_set(IPAddress, 6), DeviceIDs=make_set(tostring(DeviceDetail.deviceId), 4) by UserPrincipalName, SessionId\n| where DistinctASNs >= 2 and array_length(Countries) >= 2\n| order by DistinctASNs desc',
    commandOutputTitle: 'Sample KQL Cross-Country SessionId Hit',
    commandOutputSample: 'UserPrincipalName           SessionId                            DistinctASNs Countries     IPs\n-----------------           ---------                            ------------ ---------     ---\ndev.lead@contoso-demo.invalid ee11ff22-0000-4000-8000-000000000049 2            ["US","DE"]   ["203.0.113.22","198.51.100.240"]',
    triageSteps: [
      'Load Entra Sign-In JSON (interactive + non-interactive) into AuditVane to surface AV-009 multi-country hops.',
      'Inspect the earliest timestamp of the matching sessionId to determine AiTM proxy capture versus endpoint infostealer theft.',
      'Execute Revoke-MgUserSignInSession immediately and reset credentials.',
      'If sessionId began on a compliant corporate laptop, isolate and image the workstation for infostealer malware immediately.'
    ],
    verificationChecklist: [
      'Terminated active persistent cookies via Revoke-MgUserSignInSession (verified with 50133/50173).',
      'Scanned originating corporate endpoint with EDR when sessionId started locally.',
      'Evaluated CA Persistent Browser Session = Never persistent on unmanaged hosts and Token Protection.'
    ],
    pitfalls: [
      'Mobile VPN reconnects and cellular roaming can switch IPs under a single sessionId—always confirm whether deviceId stayed identical and whether ASN belongs to corporate VPN or mobile carrier.',
      'Forgetting to check EDR after infostealer cookie theft leaves the endpoint ready to steal fresh cookies the moment the user logs back in.'
    ],
    faqs: [
      { q: 'Are ESTSAUTHPERSISTENT cookies logged inside Entra ID?', a: 'No—Entra masks raw cookies. Track them indirectly via sessionId continuity across IPs, ASNs, compliance states, and "Previously satisfied" authentication claims.' },
      { q: 'How do I tell infostealer theft apart from AiTM phishing?', a: 'If the sessionId began on the victim’s real compliant laptop and later jumped to a foreign VPS, suspect an infostealer; if it began on a proxy VPS, suspect AiTM.' },
      { q: 'Does disabling KMSI stop cookie theft completely?', a: 'No—non-persistent ESTSAUTH cookies can still be replayed while the session lives, though disabling persistence shortens attacker dwell time significantly.' }
    ],
    relatedSlugs: [
      'aadsts50140-kmsi-interrupt-aitm-analysis',
      'aadsts50133-session-revoked-token-forensics',
      'primary-refresh-token-prt-and-session-cookie-replay-indicators'
    ]
  },
  {
    slug: 'originaltransfermethod-device-code-qr-logs',
    layoutVariant: 'reference',
    seoTitle: 'OriginalTransferMethod Entra Forensics',
    title: 'OriginalTransferMethod Reference: Hunting Device Code & QR Phishing in Entra',
    description: 'Use originalTransferMethod in Microsoft Entra ID sign-in logs to detect deviceCodeFlow phishing, token transfer anomalies, and QR-code compromises.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'originalTransferMethod Entra logs',
    mitreId: 'T1528',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-16',
    directAnswer: 'The originalTransferMethod field in Microsoft Entra ID Sign-In logs records how the underlying authentication token or session originally entered the flow—including critical values like deviceCodeFlow, authenticationTransfer (used when moving auth across devices such as QR sign-ins), and none. Hunting unexpected deviceCodeFlow or cross-device transfer anomalies catches modern phishing even without reverse proxies.',
    intro: [
      'Phishing attacks targeting Microsoft 365 have evolved past plain password pages. Modern lures rely heavily on Device Code Flow (tricking victims into entering an 8-digit code at microsoft.com/devicelogin) and cross-device authentication transfers (such as mobile QR code prompts embedded in PDF attachments).',
      'Inside raw Entra ID Sign-In JSON, the single field originalTransferMethod preserves how that session originally arrived—even hours or days later inside background non-interactive refresh-token entries.'
    ],
    deepDive: [
      'Because originalTransferMethod persists onto subsequent token refreshes, hunters can catch Device Code compromises long after the initial interactive login expired from short dashboards. Filter AADNonInteractiveUserSignInLogs specifically for originalTransferMethod == "deviceCodeFlow" paired with Microsoft Office, Azure CLI, or Graph Command Line Tools.',
      'Note that authenticationTransfer also occurs legitimately when users scan a QR code on a Windows lock screen or pass authentication from desktop to mobile Authenticator—so corroborate with IP/ASN mismatch, device compliance, and Identity Protection risk.'
    ],
    scenario: 'A weekly AuditVane review of non-interactive JSON logs spots originalTransferMethod = deviceCodeFlow on finance.vp@contoso-demo.invalid accessing Exchange Online from 192.0.2.212 with userAgent = python-requests/2.32.3. Checking back three days finds the original AADSTS70016 polling burst—exposing an active stealth takeover that generated zero impossible-travel alerts on day one.',
    fieldTable: [
      ['originalTransferMethod = deviceCodeFlow', 'Token minted via OAuth Device Code Flow', 'Rare on non-IT users; high phishing signal'],
      ['originalTransferMethod = authenticationTransfer', 'Auth transferred across devices (QR/broker)', 'Verify against legitimate mobile handoffs'],
      ['originalTransferMethod = none', 'Standard direct login / PRT flow', 'Normal baseline for majority of workforce'],
      ['appDisplayName / appId', 'Client ID bound to transferred token', 'Office/CLI/Graph tools frequently abused'],
      ['isInteractive = false', 'Field persists on silent refresh tokens', 'Enables retroactive Device Code discovery'],
      ['userAgent / ipAddress', 'Replay client consuming transferred token', 'External VPS + script UA confirms hijack']
    ],
    comparisonTitle: 'Key Values of originalTransferMethod in Entra ID Sign-In JSON',
    comparisonHeaders: ['Field Value', 'Authentication Mechanism', 'Baseline vs. Threat Signal'],
    comparisonRows: [
      ['none', 'Direct browser, SSO, or Windows PRT', 'Normal vast majority of corporate traffic'],
      ['deviceCodeFlow', 'OAuth 2.0 8-character device code login', 'Expected on Teams Rooms/CLI; suspicious on Finance/HR'],
      ['authenticationTransfer', 'Cross-device sign-in handoff (e.g., QR)', 'Verify mobile device ownership & IP consistency'],
      ['(blank / omitted)', 'Older API schema or system flow', 'Use fallback authenticationProtocol checks']
    ],
    jsonTitle: 'Entra ID Sign-In JSON Showing originalTransferMethod Persistence',
    jsonSample: '{\n  "id": "signin-otm-j50",\n  "createdDateTime": "2026-12-12T09:05:31Z",\n  "userPrincipalName": "finance.vp@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "192.0.2.212",\n  "isInteractive": false,\n  "originalTransferMethod": "deviceCodeFlow",\n  "incomingTokenType": "refreshToken",\n  "userAgent": "python-requests/2.32.3",\n  "conditionalAccessStatus": "success",\n  "status": { "errorCode": 0 }\n}',
    jsonWalkthrough: [
      'Even three days after initial phishing, originalTransferMethod = deviceCodeFlow remains stamped onto the non-interactive refresh record—making retroactive hunting fast and accurate.'
    ],
    commandTitle: 'KQL Hunt for All Non-Standard originalTransferMethod Values',
    commandSample: '// Inventory every deviceCodeFlow or authenticationTransfer token across 30 days\nunion SigninLogs, AADNonInteractiveUserSignInLogs\n| where TimeGenerated > ago(30d) and OriginalTransferMethod in ("deviceCodeFlow", "authenticationTransfer")\n| summarize Hits=count(), IPs=make_set(IPAddress, 6), Apps=make_set(AppDisplayName, 6) by UserPrincipalName, OriginalTransferMethod\n| order by OriginalTransferMethod desc, Hits desc',
    commandOutputTitle: 'Sample KQL Transfer-Method Inventory',
    commandOutputSample: 'UserPrincipalName             OriginalTransferMethod Hits IPs              Apps\n-----------------             ---------------------- ---- ---              ----\nfinance.vp@contoso-demo.invalid deviceCodeFlow       41   ["192.0.2.212"]  ["Office 365 Exchange Online"]',
    triageSteps: [
      'Import both interactive and non-interactive Sign-In JSON exports into AuditVane.',
      'Filter for originalTransferMethod values matching deviceCodeFlow or unexpected authenticationTransfer.',
      'Verify whether the affected employee actually logged into a headless CLI or meeting-room screen.',
      'If unauthorized, revoke sessions, reset password, check mailbox rules (AV-001), and block Device Code Flow via Conditional Access.'
    ],
    verificationChecklist: [
      'Reviewed both interactive and non-interactive log streams for deviceCodeFlow.',
      'Confirmed Conditional Access Authentication Flow blocks Device Code Flow for general staff.',
      'Verified no lingering FOCI/Office refresh tokens remained alive post-revocation.'
    ],
    pitfalls: [
      'QR-code phishing emails sending users to external phishing domains (Quishing -> AiTM) often show originalTransferMethod = none once the proxy logs in—only native Microsoft cross-device QR handoffs record authenticationTransfer.',
      'Do not omit AADNonInteractiveUserSignInLogs or you miss long-tail Device Code token usage.'
    ],
    faqs: [
      { q: 'Does originalTransferMethod survive on refresh-token events?', a: 'Yes—Entra copies the original transfer method onto subsequent non-interactive refresh records, letting defenders spot historic Device Code phishing.' },
      { q: 'Are all authenticationTransfer events malicious?', a: 'No. Windows QR sign-in and legitimate mobile-to-desktop broker transfers emit authenticationTransfer normally; check ASN, device compliance, and user role.' },
      { q: 'How do I block unauthorized deviceCodeFlow logins?', a: 'Enable a Conditional Access policy targeting Conditions -> Authentication flows -> Device code flow with Grant = Block.' }
    ],
    relatedSlugs: [
      'aadsts70016-device-code-pending-polling-logs',
      'device-code-phishing-detection-in-entra-id-sign-in-logs',
      'incomingtokentype-entra-sign-in-forensics'
    ]
  },
  {
    slug: 'incomingtokentype-entra-sign-in-forensics',
    layoutVariant: 'walkthrough',
    seoTitle: 'IncomingTokenType Entra Forensics Guide',
    title: 'IncomingTokenType Walkthrough: Forensic Artifact Guide for Entra ID Logs',
    description: 'Decode incomingTokenType values (primaryRefreshToken, saml11, saml20, refreshToken, none) in Entra ID sign-in logs to trace token theft and replays.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'incomingTokenType Entra forensics',
    mitreId: 'T1550',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-17',
    directAnswer: 'The incomingTokenType field in Microsoft Entra ID Sign-In logs reveals what credential artifact initiated a sign-in request—including none (fresh password/interactive), primaryRefreshToken (PRT bound to a Windows/mobile device), refreshToken (OAuth refresh artifact), saml11/saml20 (federated assertion), and remoteNGC. In DFIR, unexpected token-type shifts uncover stolen PRTs, forged SAML assertions, and headless refresh loops.',
    intro: [
      'During incident reconstruction, knowing a login succeeded (errorCode 0) is only half the story—analysts must know HOW the caller authenticated. Did they type a password, present a device-bound Primary Refresh Token, exchange an OAuth refresh token, or replay a federated SAML assertion?',
      'Inside raw Entra ID Sign-In JSON exports, incomingTokenType answers that exact question in one attribute, letting responders spot impossible transitions such as a Windows PRT suddenly arriving from an unmanaged Linux VM or a federated SAML20 assertion bypassing your external IdP.'
    ],
    deepDive: [
      'Every value exposes a distinct attack surface: primaryRefreshToken anomalies on unknown external ASNs warrant immediate endpoint forensic imaging for PRT extraction; refreshToken spikes with scripted User-Agents indicate stolen OAuth or AiTM refresh tokens; unexpected saml20 assertions targeting non-federated identities demand Golden SAML / signing-certificate review.',
      'Combining incomingTokenType with deviceDetail.deviceId and uniqueTokenIdentifier gives crisp forensic certainty during post-compromise root-cause analysis.'
    ],
    scenario: 'During an investigation into a suspected admin compromise (sec.admin@contoso-demo.invalid), Entra logs reveal incomingTokenType = primaryRefreshToken suddenly appearing from 198.51.100.138 with no corresponding corporate VPN subnet and an elevated riskLevelDuringSignIn. Loading the JSON into AuditVane illuminates AV-006 and AV-009—escalating immediately from a simple phishing ticket to full endpoint PRT-theft containment and workstation isolation.',
    fieldTable: [
      ['incomingTokenType = none', 'Fresh credential / cookie / interactive login', 'Baseline interactive auth or password spray'],
      ['primaryRefreshToken', 'Device-bound PRT from WAM / Broker', 'Unfamiliar ASN + PRT signals endpoint theft'],
      ['refreshToken', 'OAuth 2.0 refresh token redemption', 'Dominates non-interactive AiTM replay loops'],
      ['saml11 / saml20', 'Federated SAML assertion presented', 'Audit unexpected shifts or Golden SAML risk'],
      ['remoteNGC', 'Windows Hello remote / FIDO auth flow', 'Tracks passwordless hardware-bound logins'],
      ['deviceDetail.deviceId', 'Claimed hardware identity for token', 'Empty ID + PRT claim is high-urgency anomaly']
    ],
    comparisonTitle: 'Forensic Meaning of incomingTokenType Values in Entra ID',
    comparisonHeaders: ['incomingTokenType', 'Normal Origin', 'Primary Incident-Response Concern'],
    comparisonRows: [
      ['none', 'Fresh browser password or SSO cookie', 'Password spray, AiTM proxy capture, cookie replay'],
      ['primaryRefreshToken', 'Entra-joined Windows / Intune mobile WAM', 'Workstation malware extracting/replaying PRT'],
      ['refreshToken', 'Desktop apps & silent browser refresh', 'Stolen AiTM / Device Code / FOCI refresh token'],
      ['saml11 / saml20', 'AD FS, Okta, PingFederate assertion', 'Compromised IdP signing key / Golden SAML']
    ],
    jsonTitle: 'Entra ID Sign-In JSON Highlighting primaryRefreshToken Anomaly',
    jsonSample: '{\n  "id": "signin-itt-k51",\n  "createdDateTime": "2026-12-13T12:41:09Z",\n  "userPrincipalName": "sec.admin@contoso-demo.invalid",\n  "appDisplayName": "Microsoft Azure Portal",\n  "ipAddress": "198.51.100.138",\n  "incomingTokenType": "primaryRefreshToken",\n  "deviceDetail": { "deviceId": "9999aaaa-0000-4000-8000-000000000051", "operatingSystem": "Windows10", "isCompliant": true },\n  "riskLevelDuringSignIn": "high",\n  "conditionalAccessStatus": "success",\n  "status": { "errorCode": 0 }\n}',
    jsonWalkthrough: [
      'Even when isCompliant reads true because a valid PRT carries device claims, an unexpected hosting-VPS IP presenting a primaryRefreshToken demands immediate workstation isolation and token revocation.'
    ],
    commandTitle: 'KQL Query Profiling incomingTokenType Shifts per Privileged User',
    commandSample: '// Baseline incomingTokenType values and flag rare transitions (e.g., sudden PRT/SAML)\nunion SigninLogs, AADNonInteractiveUserSignInLogs\n| where TimeGenerated > ago(14d) and ResultType == "0"\n| summarize Count=count(), DistinctIPs=dcount(IPAddress), SampleIPs=make_set(IPAddress, 5) by UserPrincipalName, IncomingTokenType\n| order by UserPrincipalName asc, Count desc',
    commandOutputTitle: 'Sample KQL Token-Type Breakdown',
    commandOutputSample: 'UserPrincipalName              IncomingTokenType     Count DistinctIPs SampleIPs\n-----------------              -----------------     ----- ----------- ---------\nsec.admin@contoso-demo.invalid primaryRefreshToken   4     2           ["203.0.113.10","198.51.100.138"]',
    triageSteps: [
      'Export both interactive and non-interactive Sign-In JSON logs into AuditVane.',
      'Inspect incomingTokenType during the exact window of anomalous IP hops (AV-009) or high-risk sign-ins (AV-006).',
      'If primaryRefreshToken originated externally, isolate the corresponding deviceId in EDR for credential-theft scanning.',
      'If saml20 originated unexpectedly, inspect AD FS/IdP token-signing certificates and audit Directory federation events.'
    ],
    verificationChecklist: [
      'Identified exact token artifact powering every suspicious errorCode 0 sign-in.',
      'Isolated corporate endpoint if primaryRefreshToken theft was indicated.',
      'Revoked refresh tokens and invalidated affected device/user sessions.'
    ],
    pitfalls: [
      'Remember that PRTs naturally appear as trusted/compliant inside Entra logs even if stolen off a compromised host—rely on ASN, EDR telemetry, and Token Protection.',
      'Do not expect incomingTokenType to populate consistently on every legacy protocol row; inspect clientAppUsed for IMAP/POP/SMTP.'
    ],
    faqs: [
      { q: 'Why does a stolen PRT show isCompliant = true in Entra logs?', a: 'Because the Primary Refresh Token itself carries the enrolled device identity; replaying it satisfies device checks unless Token Protection or endpoint isolation cuts it off.' },
      { q: 'What value appears when someone logs in with a raw password?', a: 'Typically incomingTokenType = none, indicating no prior refresh token, PRT, or SAML assertion was presented.' },
      { q: 'Can AuditVane inspect incomingTokenType in exported JSON?', a: 'Yes—click any Sign-In row in AuditVane to open the Event Inspector and view all nested raw Entra JSON fields.' }
    ],
    relatedSlugs: [
      'primary-refresh-token-prt-and-session-cookie-replay-indicators',
      'entra-token-protection-bound-token-logs',
      'uniquetokenidentifier-entra-replay-hunting'
    ]
  },
  {
    slug: 'uniquetokenidentifier-entra-replay-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'UniqueTokenIdentifier Replay Hunting',
    title: 'UniqueTokenIdentifier Hunting: Tracking Entra ID Token Replay & Correlation',
    description: 'Use uniqueTokenIdentifier (UTI) in Entra ID sign-in logs to correlate token reuse across APIs, spot impossible-IP replays, and scope IR blast radius.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'uniqueTokenIdentifier Entra replay',
    mitreId: 'T1550',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-17',
    directAnswer: 'The uniqueTokenIdentifier (UTI) in Microsoft Entra ID Sign-In logs uniquely tags a specific issued token artifact—analogous to a cryptographic token ID. In threat hunting and forensics, pivoting on uniqueTokenIdentifier across interactive, non-interactive, and Microsoft Graph logs exposes the exact downstream API calls executed by a stolen token and detects unauthorized cross-IP token replay.',
    intro: [
      'During complex cloud intrusions, a single user often holds five legitimate sessions open simultaneously across laptop, phone, browser, and Teams desktop. Relying only on userPrincipalName mixes benign employee email traffic with attacker exfiltration.',
      'UniqueTokenIdentifier (UTI) gives incident responders a surgical scalpel: tagging individual tokens so analysts can trace precisely which resource accesses, MailItemsAccessed calls, or Graph queries belonged to a specific compromised session—without guessing.'
    ],
    deepDive: [
      'Inside Microsoft Sentinel and exported Entra JSON files, correlate uniqueTokenIdentifier alongside sessionId and correlationId. Remember the hierarchy: one correlationId tracks a single login handshake; one sessionId spans a broader SSO session across multiple apps; uniqueTokenIdentifier uniquely marks an individual issued token artifact.',
      'Seeing the exact same uniqueTokenIdentifier appear from two unrelated external ASNs—or linking a UTI from a flagged AiTM login straight into Microsoft Graph Activity Logs—delivers rock-solid scoping evidence for breach-disclosure reviews.'
    ],
    scenario: 'Following a high-risk AiTM alert on treasury@contoso-demo.invalid from 203.0.113.152, IR grabs uniqueTokenIdentifier = uti-demo-52009a from the raw Entra Sign-In JSON. Pivoting on that identifier inside Graph activity and non-interactive logs isolates exactly 14 unauthorized API reads executed by that stolen token—separating them cleanly from 300 normal employee sessions occurring the same afternoon.',
    fieldTable: [
      ['uniqueTokenIdentifier', 'Unique ID of issued Entra token', 'Surgical scoping pivot across Graph/Audit logs'],
      ['sessionId', 'Parent SSO session grouping multiple UTIs', 'Links sibling tokens issued under same cookie'],
      ['correlationId', 'Single authentication request chain', 'Groups password -> MFA -> 0 steps together'],
      ['ipAddress / ASN', 'Network redeeming matching UTI', '2+ unrelated ASNs using same UTI = replay'],
      ['appDisplayName / resourceId', 'API audience receiving token', 'Maps exact blast radius of stolen token'],
      ['userAgent', 'Client consuming matching UTI', 'Detects browser-to-script handoff mid-token']
    ],
    comparisonTitle: 'Entra ID Correlation Identifiers Explained for DFIR',
    comparisonHeaders: ['Identifier', 'Scope / Lifespan', 'Best Forensic Use Case'],
    comparisonRows: [
      ['correlationId', 'Single auth attempt / handshake', 'Linking 50074 -> 50140 -> 0 in one login'],
      ['sessionId', 'Entire SSO session across apps/cookies', 'Detecting ESTSAUTHPERSISTENT cookie hops'],
      ['uniqueTokenIdentifier', 'Specific issued token instance', 'Scoping exact API reads & cross-IP token replay'],
      ['id (event ID)', 'Single log row only', 'Citation reference inside IR reports']
    ],
    jsonTitle: 'Entra ID Sign-In JSON Carrying uniqueTokenIdentifier',
    jsonSample: '{\n  "id": "signin-uti-l52",\n  "createdDateTime": "2026-12-13T18:04:22Z",\n  "userPrincipalName": "treasury@contoso-demo.invalid",\n  "appDisplayName": "Microsoft Graph",\n  "ipAddress": "203.0.113.152",\n  "uniqueTokenIdentifier": "uti-demo-52009a",\n  "sessionId": "aa11cc22-0000-4000-8000-000000000052",\n  "correlationId": "bb22dd33-0000-4000-8000-000000000052",\n  "conditionalAccessStatus": "success",\n  "status": { "errorCode": 0 }\n}',
    jsonWalkthrough: [
      'Copy uti-demo-52009a directly from AuditVane’s Event Inspector to query MicrosoftGraphActivityLogs or correlate downstream token replay without polluting your scope with normal employee traffic.'
    ],
    commandTitle: 'KQL Hunt for Cross-IP uniqueTokenIdentifier Reuse & Graph Pivots',
    commandSample: '// Detect identical UniqueTokenIdentifier seen across distinct external IPs\nunion SigninLogs, AADNonInteractiveUserSignInLogs\n| where TimeGenerated > ago(14d) and isnotempty(UniqueTokenIdentifier)\n| summarize DistinctIPs=dcount(IPAddress), IPs=make_set(IPAddress, 6), Apps=make_set(AppDisplayName, 6), UAs=make_set(UserAgent, 4) by UserPrincipalName, UniqueTokenIdentifier\n| where DistinctIPs >= 2\n| order by DistinctIPs desc',
    commandOutputTitle: 'Sample KQL UTI Cross-IP Replay Table',
    commandOutputSample: 'UserPrincipalName             UniqueTokenIdentifier DistinctIPs IPs                               Apps\n-----------------             --------------------- ----------- ---                               ----\ntreasury@contoso-demo.invalid uti-demo-52009a       2           ["203.0.113.152","192.0.2.210"]   ["Microsoft Graph"]',
    triageSteps: [
      'Inspect raw Event Inspector JSON in AuditVane to extract uniqueTokenIdentifier, sessionId, and correlationId from confirmed malicious rows.',
      'Pivot on uniqueTokenIdentifier across Entra non-interactive logs and MicrosoftGraphActivityLogs.',
      'Catalog every endpoint and resource touched exclusively by the compromised token for precise breach scoping.',
      'Execute Revoke-MgUserSignInSession and confirm no subsequent refreshes issue under that sessionId.'
    ],
    verificationChecklist: [
      'Scoped exact API/resource access tied to the compromised uniqueTokenIdentifier.',
      'Verified no secondary tokens shared the same parent sessionId post-revocation.',
      'Preserved UTI references inside the final DFIR incident timeline.'
    ],
    pitfalls: [
      'Do not confuse uniqueTokenIdentifier with Purview UAL ClientSessionId—Purview Exchange records use SessionId matching Entra’s sessionId/ClientInfo rather than always exposing UTI.',
      'Remember that access tokens issued before revocation may remain briefly usable inside non-CAE apps even after refresh fails.'
    ],
    faqs: [
      { q: 'What is the difference between sessionId and uniqueTokenIdentifier?', a: 'sessionId spans an entire SSO login session across apps and renewals, whereas uniqueTokenIdentifier targets a single issued token instance.' },
      { q: 'Can one uniqueTokenIdentifier legitimately appear on two IPs?', a: 'Rarely—dual-stack IPv4/IPv6 transitions or mobile roaming can switch IPs, so verify ASN ownership and User-Agent consistency before declaring replay.' },
      { q: 'Where is uniqueTokenIdentifier most useful post-breach?', a: 'Linking a malicious Entra Sign-In directly to MicrosoftGraphActivityLogs to prove exactly which Graph API calls a stolen token executed.' }
    ],
    relatedSlugs: [
      'incomingtokentype-entra-sign-in-forensics',
      'estsauthpersistent-cookie-theft-entra-logs',
      'entra-token-protection-bound-token-logs'
    ]
  },
  {
    slug: 'crosstenantaccesstype-b2b-sign-in-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'CrossTenantAccessType B2B Forensics',
    title: 'CrossTenantAccessType Forensics: Hunting B2B & Multi-Tenant Abuse in Entra',
    description: 'Analyze crossTenantAccessType, homeTenantId, and resourceTenantId in Entra ID logs to spot compromised vendor guests and cross-tenant pivots.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'crossTenantAccessType B2B forensics',
    mitreId: 'T1199',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-14',
    updated: '2026-12-18',
    directAnswer: 'The crossTenantAccessType field in Microsoft Entra ID Sign-In logs identifies whether a login crossed tenant boundaries via b2bCollaboration, b2bDirectConnect, microsoftSupport, serviceProvider (delegated admin), or passthrough. Correlating it with homeTenantId and resourceTenantId uncovers compromised vendor guests, rogue outbound employee logins to attacker tenants, and risky MSP pivots.',
    intro: [
      'Business Email Compromise and data exfiltration rarely respect tenant walls anymore. Attackers routinely hijack an external vendor’s Microsoft 365 account to enter your shared Teams channels, or trick your own employees into authenticating outward into an attacker-controlled Entra tenant hosting illicit OAuth apps.',
      'Microsoft Entra ID records every cross-tenant hop cleanly inside crossTenantAccessType, homeTenantId, and resourceTenantId. Auditing those three fields together turns invisible partner sprawl into a crisp cross-organization threat map.'
    ],
    deepDive: [
      'Distinguish inbound vs. outbound cross-tenant forensics cleanly. Inbound anomalies (homeTenantId != your tenant) reveal compromised vendor guests entering your SharePoint or MSP technicians crossing in via serviceProvider/delegatedAdmin. Outbound anomalies (resourceTenantId != your tenant) reveal your own employees signing into unfamiliar external tenants—potentially exposing corporate tokens or collaborating on attacker-hosted Teams phishing rooms.',
      'Review Cross-Tenant Access Settings alongside Sign-In logs so MFA trust and B2B access stay restricted to approved business partners rather than wide open to every Entra tenant on earth.'
    ],
    scenario: 'A weekly AuditVane hunt on crossTenantAccessType spots an internal engineer (eng.09@contoso-demo.invalid) showing outbound b2bCollaboration logins into an unrecognized external resourceTenantId from 198.51.100.145, alongside inbound vendor guest traffic jumping across two foreign countries. IR audits SharePoint sharing links (AV-010), suspends unauthorized external collaborations, and locks outbound Cross-Tenant Access defaults.',
    fieldTable: [
      ['crossTenantAccessType = b2bCollaboration', 'Guest identity collaborating across tenants', 'Track both inbound guests and outbound staff'],
      ['crossTenantAccessType = b2bDirectConnect', 'Shared Teams Connect channel access', 'Monitor unfamiliar partner tenant GUIDs'],
      ['crossTenantAccessType = serviceProvider', 'MSP/CSP delegated admin cross-tenant', 'High privilege — verify every partner GUID'],
      ['homeTenantId', 'Tenant owning user identity', 'Identifies compromised partner organization'],
      ['resourceTenantId', 'Tenant hosting accessed app/data', 'Spots staff signing into rogue external tenants'],
      ['userType = Guest / Member', 'Identity classification in local tenant', 'Separates incoming vendors from outbound staff']
    ],
    comparisonTitle: 'Inbound vs. Outbound Cross-Tenant Risk Analysis',
    comparisonHeaders: ['Direction', 'Tenant Field Check', 'Primary Risk & Detection Goal'],
    comparisonRows: [
      ['Inbound Guest', 'homeTenantId != your tenant GUID', 'Compromised supplier accessing SharePoint/Teams'],
      ['Inbound MSP / Partner', 'crossTenantAccessType = serviceProvider', 'Compromised MSP pivoting to Azure/Entra Admin'],
      ['Outbound Employee', 'resourceTenantId != your tenant GUID', 'Staff logging into rogue external tenant / lure'],
      ['Internal Only', 'homeTenantId == resourceTenantId', 'Standard single-tenant traffic']
    ],
    jsonTitle: 'Entra ID Cross-Tenant B2B Sign-In JSON Record',
    jsonSample: '{\n  "id": "signin-xtenant-m53",\n  "createdDateTime": "2026-12-14T11:22:09Z",\n  "userPrincipalName": "vendor.ap_supplier.invalid#EXT#@contoso-demo.invalid",\n  "userType": "Guest",\n  "homeTenantId": "11112222-3333-4444-5555-666677778888",\n  "resourceTenantId": "aaaa0000-bbbb-1111-cccc-222233334444",\n  "crossTenantAccessType": "b2bCollaboration",\n  "appDisplayName": "Office 365 SharePoint Online",\n  "ipAddress": "198.51.100.145",\n  "conditionalAccessStatus": "success",\n  "status": { "errorCode": 0 }\n}',
    jsonWalkthrough: [
      'Comparing homeTenantId against resourceTenantId separates external guests cleanly—and pivoting on 11112222-3333-4444-5555-666677778888 maps every file and channel shared with that supplier.'
    ],
    commandTitle: 'KQL Hunt Mapping Rare Cross-Tenant Partner GUIDs',
    commandSample: '// Inventory every external home or resource tenant touching your organization\nSigninLogs\n| where TimeGenerated > ago(30d) and CrossTenantAccessType != "none" and isnotempty(CrossTenantAccessType)\n| summarize Logins=count(), Users=dcount(UserPrincipalName), Apps=make_set(AppDisplayName, 5), IPs=make_set(IPAddress, 5) by CrossTenantAccessType, HomeTenantId, ResourceTenantId\n| order by Logins asc',
    commandOutputTitle: 'Sample KQL Rare External Tenant Report',
    commandOutputSample: 'CrossTenantAccessType HomeTenantId                         ResourceTenantId                     Logins Users\n--------------------- ------------                         ----------------                     ------ -----\nb2bCollaboration      11112222-3333-4444-5555-666677778888 aaaa0000-bbbb-1111-cccc-222233334444 2      1',
    triageSteps: [
      'Export Entra Sign-In JSON logs and Purview SharePoint logs into AuditVane.',
      'Filter for crossTenantAccessType values other than none and inspect rare homeTenantId / resourceTenantId GUIDs.',
      'Audit SharePoint downloads and sharing links (AV-010) for any risky inbound guest tenant.',
      'Restrict default outbound/inbound Cross-Tenant Access Settings to explicitly allowlisted business partners.'
    ],
    verificationChecklist: [
      'Reviewed all serviceProvider/delegatedAdmin cross-tenant sign-ins against approved MSPs.',
      'Verified unknown external guest accounts were disabled and notified.',
      'Tightened Cross-Tenant Access default B2B collaboration settings.'
    ],
    pitfalls: [
      'Organizations often lock down inbound B2B guests while forgetting outbound cross-tenant rules—leaving employees free to sign into attacker-owned external tenants.',
      'Remember that trusting partner MFA claims blindly passes partner MFA weaknesses straight into your SharePoint sites.'
    ],
    faqs: [
      { q: 'What does crossTenantAccessType = serviceProvider indicate?', a: 'An MSP, CSP, or partner technician authenticated across tenants via a delegated administration relationship—monitor closely for supply-chain risk.' },
      { q: 'Why audit resourceTenantId as well as homeTenantId?', a: 'Checking resourceTenantId catches outbound sign-ins where your own employees access external tenants hosting unknown apps or Teams chats.' },
      { q: 'Can Conditional Access enforce MFA on B2B guests?', a: 'Yes—either require MFA directly in your resource tenant or explicitly configure trusted inbound MFA claims per approved partner tenant.' }
    ],
    relatedSlugs: [
      'aadsts530034-delegated-admin-ca-block-logs',
      'aadsts530032-security-policy-block-entra-logs',
      'aadsts50020-external-guest-tenant-error-logs'
    ]
  },
  {
    slug: 'entra-token-protection-bound-token-logs',
    layoutVariant: 'reference',
    seoTitle: 'Entra Token Protection Telemetry Guide',
    title: 'Entra ID Token Protection Logs: Monitoring Device-Bound Sign-In Telemetry',
    description: 'Audit Microsoft Entra ID Token Protection sign-in telemetry to verify cryptographically bound refresh tokens and catch stolen-token replay failures.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'Entra token protection logs',
    mitreId: 'T1550',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-18',
    directAnswer: 'Microsoft Entra ID Token Protection cryptographically binds refresh tokens and supported session artifacts to the device key (TPM/Windows WAM) so stolen tokens become useless on another machine. In Sign-In logs, inspect sessionLifetimePolicies, Conditional Access Token Protection policy outcomes, and tokenProtectionStatus fields to confirm enforcement and catch replay attempts failing off-device.',
    intro: [
      'Traditional Conditional Access evaluates device compliance only at login time—meaning once a Primary Refresh Token or browser refresh token leaves a device via malware or AiTM interception, a second machine can sometimes replay it freely. Entra ID Token Protection closes that gap by cryptographically tying eligible tokens to proof-of-possession device keys.',
      'Deploying Token Protection blindly without verifying Sign-In telemetry creates blind spots: unsupported browsers, Linux hosts, or legacy apps bypass binding or fall outside scope. Monitoring Entra’s Token Protection sign-in fields confirms which sessions are truly device-bound versus still portable.'
    ],
    deepDive: [
      'Inside Sign-In logs and Conditional Access session controls, pay special attention to policies enforcing Token Protection for sign-in sessions (supported across core desktop/WAM apps like Exchange, SharePoint, Teams, and Edge on Windows). Check whether conditionalAccessPolicies report result = success, reportOnlyFailure, or notApplied—and investigate any tokenProtection failure hitting from an unfamiliar IP.',
      'Treat a Token Protection block originating outside the employee’s enrolled Windows device as high-signal proof of token-theft replay: somebody tried using a cryptographically bound token on hardware lacking the private key.'
    ],
    scenario: 'A tenant enables Token Protection in enforcing mode for Windows desktop Exchange and SharePoint sessions. Overnight, an analyst spots a Conditional Access Token Protection failure on cfo.office@contoso-demo.invalid from 203.0.113.195 with blank deviceId. Importing the JSON into AuditVane surfaces AV-006 and AV-009—confirming a stolen refresh token failed cryptographic proof-of-possession checks and prompting immediate endpoint EDR investigation.',
    fieldTable: [
      ['appliedConditionalAccessPolicies[]', 'Shows Token Protection session control verdict', 'Enforced failure flags off-device token replay'],
      ['incomingTokenType = primaryRefreshToken', 'PRT participating in device binding', 'Strongest binding via Windows TPM WAM'],
      ['tokenProtectionStatus / session controls', 'Indicates bound vs unbound token state', 'Spot apps still minting portable bearer tokens'],
      ['deviceDetail.isCompliant / deviceId', 'Hardware key host validation', 'Empty ID failing binding = stolen replay'],
      ['clientAppUsed / appDisplayName', 'Indicates supported app coverage', 'Verify core M365 desktop & web coverage'],
      ['ipAddress / ASN', 'Origin failing proof-of-possession', 'Foreign VPS triggers immediate EDR triage']
    ],
    comparisonTitle: 'Standard Bearer Refresh Token vs. Token-Protection Bound Token',
    comparisonHeaders: ['Security Property', 'Standard Bearer Token', 'Device-Bound Token (Token Protection)'],
    comparisonRows: [
      ['Replayed on Attacker VM', 'Succeeds until expired or revoked', 'Rejected — attacker lacks TPM-bound private key'],
      ['AiTM Proxy Resistance', 'Vulnerable if push/TOTP MFA used', 'Strongly restricts post-capture desktop token replay'],
      ['Coverage Requirement', 'Works across all browsers & OSes', 'Requires supported OS, WAM/broker, and app clients'],
      ['Log Failure Signal', 'Succeeds silently (errorCode 0)', 'Fails CA session control cleanly on replay']
    ],
    jsonTitle: 'Entra ID Sign-In JSON With Token Protection Policy Failure',
    jsonSample: '{\n  "id": "signin-tp-n54",\n  "createdDateTime": "2026-12-14T21:10:08Z",\n  "userPrincipalName": "cfo.office@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "203.0.113.195",\n  "incomingTokenType": "refreshToken",\n  "deviceDetail": { "deviceId": "", "operatingSystem": "Linux", "isCompliant": false },\n  "conditionalAccessStatus": "failure",\n  "appliedConditionalAccessPolicies": [\n    { "displayName": "CA-Session-Token-Protection", "result": "failure", "enforcedSessionControls": ["TokenProtection"] }\n  ],\n  "status": { "errorCode": 53003, "failureReason": "Access blocked by Conditional Access token protection requirements." }\n}',
    jsonWalkthrough: [
      'A stolen refresh token landing on Linux from 203.0.113.195 failed CA-Session-Token-Protection—stopping replay cold while alerting SOC that the original Windows laptop warrants EDR inspection.'
    ],
    commandTitle: 'KQL Audit of Token Protection Policy Coverage & Failures',
    commandSample: '// Track Token Protection policy verdicts across SigninLogs and non-interactive logs\nunion SigninLogs, AADNonInteractiveUserSignInLogs\n| where TimeGenerated > ago(14d)\n| mv-expand Policy=ConditionalAccessPolicies\n| where Policy.displayName has "Token-Protection" or tostring(Policy.enforcedSessionControls) has "TokenProtection"\n| summarize Hits=count(), Users=dcount(UserPrincipalName) by PolicyResult=tostring(Policy.result), AppDisplayName, OS=tostring(DeviceDetail.operatingSystem)\n| order by Hits desc',
    commandOutputTitle: 'Sample KQL Token Protection Coverage Table',
    commandOutputSample: 'PolicyResult  AppDisplayName                OS        Hits   Users\n------------  --------------                --        ----   -----\nsuccess       Office 365 Exchange Online    Windows10 18420  312\nfailure       Office 365 Exchange Online    Linux     2      1',
    triageSteps: [
      'Run Token Protection in Report-Only mode first to verify client OS/app compatibility before enforcing.',
      'Monitor Entra Sign-In JSON exports in AuditVane for AV-006 policy failures carrying TokenProtection controls.',
      'If an off-device failure hits from an external IP, isolate the user’s originating Windows workstation for infostealer/PRT-theft scanning.',
      'Pair Token Protection with FIDO2 passkeys to defend both browser login and token-replay phases.'
    ],
    verificationChecklist: [
      'Verified Token Protection covers core Exchange, SharePoint, and Teams Windows flows.',
      'Investigated every enforcing Token Protection failure for possible endpoint theft.',
      'Confirmed unsupported mobile/Linux flows stay protected by compliance CA and FIDO2.'
    ],
    pitfalls: [
      'Do not assume Token Protection protects every third-party SaaS app automatically—unsupported clients still receive unbound bearer tokens.',
      'Remember that Report-Only mode logs gaps cleanly without blocking stolen token replays until switched to On.'
    ],
    faqs: [
      { q: 'Does Token Protection eliminate the need for FIDO2 passkeys?', a: 'No—use both. FIDO2 blocks phishing capture at the login screen, while Token Protection blocks stolen tokens from replaying off-device.' },
      { q: 'What happens if a malware-infected laptop tries replaying its own bound token on-device?', a: 'On-device abuse remains possible until EDR catches the malware; Token Protection prevents off-device exfiltration and replay from attacker VPS hosts.' },
      { q: 'Which Entra license supports Token Protection?', a: 'Token Protection requires Microsoft Entra ID P2 licensing and supported Windows/M365 client stacks configured via Conditional Access.' }
    ],
    relatedSlugs: [
      'incomingtokentype-entra-sign-in-forensics',
      'aadsts50097-device-auth-required-entra-logs',
      'primary-refresh-token-prt-and-session-cookie-replay-indicators'
    ]
  },
  {
    slug: 'continuous-access-evaluation-cae-entra-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'Entra CAE Logs & Revocation Forensics',
    title: 'Continuous Access Evaluation (CAE) Logs: Near-Real-Time Token Revocation',
    description: 'Interpret Continuous Access Evaluation (CAE) telemetry in Entra ID sign-in logs to verify near-instant session kill after breaches and IP policy blocks.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'Continuous Access Evaluation CAE logs',
    mitreId: 'T1550',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-19',
    directAnswer: 'Continuous Access Evaluation (CAE) allows Microsoft Entra ID and supported apps (Exchange, SharePoint, Teams, Microsoft Graph) to revoke active access tokens in near real time when critical events occur—such as password resets, account disablement, high user risk, or Strict Location IP changes—instead of waiting an hour for token expiry. Monitor isCae / isTenantRestricted claims in Sign-In JSON.',
    intro: [
      'Historically, an OAuth access token remained valid for roughly 60 to 90 minutes after an incident responder disabled a compromised account or clicked Revoke Sessions—leaving a dangerous window for mailbox exfiltration. Continuous Access Evaluation (CAE) closes that gap by streaming critical revocation events directly to CAE-capable resource providers.',
      'For DFIR practitioners, verifying CAE status inside Entra ID Sign-In logs answers a vital containment question: did the stolen token die immediately upon revocation, or was the attacker holding a non-CAE token capable of lingering for another hour?'
    ],
    deepDive: [
      'Entra ID also supports CAE Strict Location enforcement, which checks whether an access token jumped outside trusted named corporate IP ranges in real time. While great for preventing off-network token replay, Strict Location requires clean egress-IP documentation so traveling corporate VPN splits do not interrupt legitimate users.',
      'Check the CAE flag (isCae / conditionalAccessStatus / appliedEventTypes) alongside Revoke-MgUserSignInSession timestamps inside AuditVane timelines to measure exact time-to-containment down to the minute.'
    ],
    scenario: 'At 10:00 UTC, IR detects a compromised mailbox (exec.sec@contoso-demo.invalid) and runs Revoke-MgUserSignInSession. Because Exchange Online and Microsoft Graph honored CAE tokens (isCae = true), the attacker’s live token from 198.51.100.112 gets rejected at 10:03 UTC with AADSTS50173—chopping post-containment dwell time down from 65 minutes to under 3 minutes.',
    fieldTable: [
      ['isCae / CAE-capable client', 'Marks token governed by real-time revocation', 'False flags potential 60–90m linger window'],
      ['status.errorCode = 50173/50133', 'Token rejected upon CAE revocation push', 'Proves attacker cut off immediately'],
      ['appDisplayName', 'Exchange, SharePoint, Teams, Graph', 'Core M365 workloads support CAE natively'],
      ['ipAddress vs Named Locations', 'Strict Location IP enforcement check', 'Instant block if stolen token jumps outside office'],
      ['riskLevelAggregated = high', 'Identity Protection revocation trigger', 'Auto-fires CAE revocation event'],
      ['createdDateTime vs IR action', 'Measures real containment latency', 'Confirms <5m kill vs 1h legacy expiry']
    ],
    comparisonTitle: 'Standard 1-Hour Access Token vs. CAE-Protected Token',
    comparisonHeaders: ['Containment Scenario', 'Non-CAE Access Token', 'CAE-Enabled Token'],
    comparisonRows: [
      ['Account Disabled / Pwd Reset', 'Usable up to 60–90 min post-reset', 'Revoked near real-time (typically minutes)'],
      ['Revoke-MgUserSignInSession', 'Only blocks next refresh token exchange', 'Signals Exchange/Graph/SharePoint immediately'],
      ['High User Risk Event', 'Waits until token refresh', 'Near-instant revocation on supported APIs'],
      ['Stolen Token IP Jump', 'Accepted if token unexpired', 'Blocked instantly under Strict Location CA']
    ],
    jsonTitle: 'Entra ID Sign-In JSON Indicating CAE Token Telemetry',
    jsonSample: '{\n  "id": "signin-cae-o55",\n  "createdDateTime": "2026-12-15T10:03:11Z",\n  "userPrincipalName": "exec.sec@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "198.51.100.112",\n  "isInteractive": false,\n  "conditionalAccessStatus": "success",\n  "status": {\n    "errorCode": 50173,\n    "failureReason": "The provided grant has expired due to it being revoked, a fresh auth token is needed.",\n    "additionalDetails": "CAE revocation invalidated active access token after admin revoked sessions."\n  }\n}',
    jsonWalkthrough: [
      'Watch the delta between your Revoke-MgUserSignInSession audit log timestamp and the 50173 denial inside non-interactive Sign-Ins: CAE compresses containment latency down to minutes.'
    ],
    commandTitle: 'KQL Query Measuring CAE Adoption & Revocation Latency',
    commandSample: '// Compare CAE-capable vs non-CAE token usage across M365 applications\nunion SigninLogs, AADNonInteractiveUserSignInLogs\n| where TimeGenerated > ago(7d) and ResultType in ("0", "50173", "50133")\n| summarize Total=count(), Revoked=countif(ResultType in ("50173","50133")) by AppDisplayName, ClientAppUsed\n| order by Total desc',
    commandOutputTitle: 'Sample KQL CAE-Capable App Breakdown',
    commandOutputSample: 'AppDisplayName                ClientAppUsed                   Total  Revoked\n--------------                -------------                   -----  -------\nOffice 365 Exchange Online    Browser                         14900  42\nMicrosoft Graph               Mobile Apps and Desktop clients 9210   18',
    triageSteps: [
      'Cross-reference Directory Audit Revoke user sessions timestamps with non-interactive 50173/50133 denials inside AuditVane.',
      'Check Purview UAL MailItemsAccessed (AV-007) for any activity occurring within 60–90 minutes post-revocation on non-CAE apps.',
      'Evaluate enabling CAE Strict Location only after validating every corporate VPN egress IP is properly listed.',
      'Note that CAE-capable tokens carry longer nominal lifetimes (up to 28 hours) safely only when revocation events remain healthy.'
    ],
    verificationChecklist: [
      'Confirmed Exchange, SharePoint, Teams, and Graph rejected stolen tokens post-revocation.',
      'Verified zero MailItemsAccessed occurred after CAE revocation completed.',
      'Documented any third-party apps lacking CAE support requiring shorter token lifetimes.'
    ],
    pitfalls: [
      'Do not panic seeing nominal 24-to-28-hour access token lifetimes on CAE-capable clients—longer lifetimes are intentional because Entra revokes them in real time on critical events.',
      'Third-party SaaS apps that do not implement CAE still accept unexpired bearer tokens for up to an hour post-revocation.'
    ],
    faqs: [
      { q: 'Does CAE stop AiTM phishing attacks from stealing cookies?', a: 'No—CAE accelerates post-breach revocation and enforces Strict Location IP jumps, while FIDO2 passkeys prevent AiTM cookie theft initially.' },
      { q: 'Which apps support Entra CAE natively?', a: 'Core Microsoft workloads including Exchange Online, SharePoint Online, Microsoft Teams, and Microsoft Graph support Continuous Access Evaluation natively.' },
      { q: 'Does Strict Location CAE work cleanly for remote workers?', a: 'No—Strict Location blocks tokens whenever the IP leaves corporate named ranges, so use it cautiously for office-bound workloads or well-defined egress VPNs.' }
    ],
    relatedSlugs: [
      'aadsts50173-revoked-token-post-password-reset',
      'aadsts50133-session-revoked-token-forensics',
      'aadsts50057-disabled-account-sign-in-hunting'
    ]
  },
  {
    slug: 'fido2-passkey-registration-anomaly-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'FIDO2 Passkey Anomaly Hunting Guide',
    title: 'FIDO2 Passkey Registration Anomaly Hunting in Entra ID Audit & Sign-In Logs',
    description: 'Hunt rogue FIDO2 passkey and WebAuthn registrations in Entra ID AuditLogs and Sign-In logs to catch persistent attacker backdoors post-AiTM.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'FIDO2 passkey anomaly hunting',
    mitreId: 'T1098',
    relatedRules: ['AV-004', 'AV-006', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-15',
    updated: '2026-12-19',
    directAnswer: 'FIDO2 passkeys are the gold standard against AiTM phishing—yet if an attacker compromises a session via AiTM or a stolen Temporary Access Pass, registering a rogue FIDO2 passkey gives them phishing-resistant, password-reset-surviving persistence. Hunt Entra Directory AuditLogs for User registered security info alongside AAGUID, attestation, and preceding My Sign-Ins sign-in anomalies.',
    intro: [
      'Migrating staff onto FIDO2 security keys and synced/device-bound passkeys stops reverse-proxy phishing cold. Ironically, once an attacker grabs access to an account still carrying legacy push MFA or an unprotected onboarding gate (AADSTS50079), enrolling their own FIDO2 passkey becomes their strongest persistence backdoor.',
      'Unlike an SMS number or Authenticator push, a rogue passkey keeps working smoothly even after helpdesk resets the employee’s password—unless IR explicitly audits and deletes every FIDO2 method via Microsoft Graph.'
    ],
    deepDive: [
      'Correlate Entra Sign-In logs with Entra Directory AuditLogs inside AuditVane. Look specifically at the sequence leading up to `User registered security info` (flagged by AV-004): did the session access `My Sign-Ins` from an unfamiliar VPS IP, immediately after an AiTM login or TAP issuance, outside corporate working hours? Check the Authenticator/FIDO2 AAGUID (Authenticator Attestation GUID) in AuditLogs details to confirm whether the enrolled key matches corporate-issued YubiKeys/approved passkeys versus an unauthorized virtual authenticator.',
      'Restricting FIDO2 enrollments via Key Restrictions (AAGUID allowlisting) stops attackers from enrolling unauthorized software passkeys completely.'
    ],
    scenario: 'Four minutes after an AiTM takeover hits fin.dir@contoso-demo.invalid from 198.51.100.214, AuditLogs records User registered security info adding a FIDO2 passkey with an unapproved AAGUID. The next morning, helpdesk resets fin.dir’s password—yet the attacker logs straight back in using their passkey. Merging Sign-Ins and AuditLogs in AuditVane surfaces AV-004 + AV-006 + AV-009 instantly, exposing the rogue key for deletion.',
    fieldTable: [
      ['OperationName = User registered security info', 'New MFA / FIDO2 method enrolled', 'Flagged Critical by AuditVane AV-004'],
      ['FIDO2 / Passkey AAGUID', 'Hardware/software authenticator model GUID', 'Mismatch vs approved corporate YubiKey fleet'],
      ['appDisplayName = My Sign-Ins', 'Preceding security-info portal session', 'Foreign IP/risk elevates urgency immediately'],
      ['ipAddress / ASN mismatch', 'Enrollment origin vs user baseline', 'VPS/proxy enrolling passkey = backdoor'],
      ['Admin registered security info', 'Admin-driven enrollment event', 'Watch for compromised helpdesk enrollment'],
      ['StrongAuthenticationMethod count', 'Total active MFA methods per user', 'Sudden extra passkey on non-migrating user']
    ],
    comparisonTitle: 'Corporate Passkey Rollout vs. Rogue Backdoor Passkey Enrollment',
    comparisonHeaders: ['Telemetry Field', 'Authorized IT Rollout', 'Attacker Persistence Enrollment'],
    comparisonRows: [
      ['AAGUID / Key Model', 'Approved corporate hardware key / Authenticator', 'Unapproved virtual/software passkey AAGUID'],
      ['Preceding Sign-In', 'Corporate office IP, compliant device, TAP', 'Foreign VPS IP, high risk, AiTM errorCode 0'],
      ['Timing / Change Ticket', 'Scheduled IT migration window', 'Minutes after phish / off-hours spike'],
      ['Containment Check', 'N/A', 'Password reset ALONE fails — must delete key!']
    ],
    jsonTitle: 'Entra ID AuditLogs FIDO2 Passkey Registration JSON',
    jsonSample: '{\n  "id": "audit-fido2-p56",\n  "activityDateTime": "2026-12-15T19:04:18Z",\n  "operationName": "User registered security info",\n  "result": "success",\n  "resultReason": "User registered FIDO2 security key",\n  "initiatedBy": { "user": { "userPrincipalName": "fin.dir@contoso-demo.invalid", "ipAddress": "198.51.100.214" } },\n  "targetResources": [{ "userPrincipalName": "fin.dir@contoso-demo.invalid", "modifiedProperties": [{ "displayName": "StrongAuthenticationMethod", "newValue": "FIDO2-AAGUID-UNAPPROVED" }] }]\n}',
    jsonWalkthrough: [
      'A rogue FIDO2 key survives password resets completely: catch it by pairing AuditVane AV-004 AuditLogs entries with the foreign IP address 198.51.100.214 and unapproved AAGUID.'
    ],
    commandTitle: 'KQL Hunt & PowerShell Audit for Unapproved FIDO2 Registrations',
    commandSample: '// Sentinel KQL: hunt FIDO2 / Passkey registrations paired with risky origin IPs\nAuditLogs\n| where TimeGenerated > ago(30d) and OperationName has "security info" and ResultDescription has_any ("FIDO2", "Passkey", "passkey")\n| extend ActorIP = tostring(InitiatedBy.user.ipAddress), User = tostring(TargetResources[0].userPrincipalName)\n| join kind=leftouter (SigninLogs | where AppDisplayName == "My Sign-Ins" | project SignInTime=TimeGenerated, User=UserPrincipalName, RiskLevelDuringSignIn, SignInIP=IPAddress) on User\n| project TimeGenerated, User, ActorIP, ResultDescription, RiskLevelDuringSignIn\n\n# PowerShell: list FIDO2 keys registered on an account\nGet-MgUserAuthenticationFido2Method -UserId "fin.dir@contoso-demo.invalid"',
    commandOutputTitle: 'Sample KQL FIDO2 Enrollment Alert',
    commandOutputSample: 'TimeGenerated        User                           ActorIP         ResultDescription               RiskLevelDuringSignIn\n-------------        ----                           -------         -----------------               ---------------------\n2026-12-15T19:04:18Z fin.dir@contoso-demo.invalid   198.51.100.214  User registered FIDO2 key       high',
    triageSteps: [
      'Merge Entra Directory Audit JSON and Sign-In JSON exports inside AuditVane to surface AV-004 alerts.',
      'Check every newly registered FIDO2/Passkey AAGUID and registration IP against approved IT rollouts.',
      'Delete rogue keys explicitly using Remove-MgUserAuthenticationFido2Method—password resets will NOT remove them.',
      'Enable FIDO2 Key Restrictions (AAGUID allowlisting) and protect Register Security Info with Conditional Access + TAP.'
    ],
    verificationChecklist: [
      'Deleted every unauthorized FIDO2/passkey, Authenticator app, and phone number.',
      'Confirmed Revoke-MgUserSignInSession ran AFTER deleting the rogue key.',
      'Enabled AAGUID allowlisting and TAP-gated security-info registration.'
    ],
    pitfalls: [
      'Resetting a password leaves attacker-enrolled FIDO2 passkeys 100% functional! Always enumerate and delete rogue authentication methods explicitly.',
      'Allowing unrestricted FIDO2 enrollment without AAGUID restrictions enables attackers to bind keys inside arbitrary password managers.'
    ],
    faqs: [
      { q: 'Can an attacker survive a password reset with a rogue FIDO2 key?', a: 'Yes—FIDO2 passkeys operate as passwordless primary credentials, letting attackers log straight back in until you delete the method explicitly.' },
      { q: 'How do AAGUID Key Restrictions protect FIDO2 rollouts?', a: 'Allowlisting only approved corporate hardware key or Authenticator AAGUIDs blocks enrollment of unauthorized software passkeys.' },
      { q: 'Where are FIDO2 registrations logged in Microsoft 365?', a: 'Inside Microsoft Entra Directory AuditLogs under User registered security info (automatically flagged by AuditVane AV-004).' }
    ],
    relatedSlugs: [
      'investigating-unauthorized-mfa-registration-security-info-changes',
      'temporary-access-pass-tap-abuse-forensics',
      'aadsts50079-security-info-registration-gate'
    ]
  },
  {
    slug: 'temporary-access-pass-tap-abuse-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'Temporary Access Pass (TAP) Forensics',
    title: 'Temporary Access Pass (TAP) Abuse Forensics in Entra ID Audit & Sign-In Logs',
    description: 'Detect unauthorized Temporary Access Pass (TAP) creation and social-engineering helpdesk resets in Entra ID AuditLogs and Sign-In telemetry.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'Temporary Access Pass TAP abuse',
    mitreId: 'T1098',
    relatedRules: ['AV-004', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-20',
    directAnswer: 'A Temporary Access Pass (TAP) is a time-limited passcode in Microsoft Entra ID that satisfies MFA requirements—making it a prime target for helpdesk social-engineering attacks and compromised admins. Hunt Entra Directory AuditLogs for TAP creation events alongside unusual issuer roles, immediate My Sign-Ins MFA registrations, and subsequent passwordless FIDO2 enrollments from unmanaged IPs.',
    intro: [
      'Temporary Access Passes solve a genuine operational headache: securely onboarding new hires onto passwordless FIDO2 passkeys or recovering locked-out users without weakening MFA policy. Yet because a single TAP satisfies strong authentication outright, it also represents a high-value bypass target for threat actors impersonating employees to corporate helpdesks.',
      'In modern cloud intrusions, adversaries routinely persuade an unsuspecting IT agent—or abuse a hijacked Privileged Authentication Administrator account—to generate a TAP, redeem it from a foreign VPS, register their own Authenticator/passkey, and take permanent control.'
    ],
    deepDive: [
      'Tracking TAP abuse requires tying two Entra datasets together inside AuditVane: Directory AuditLogs (who created the TAP, targeting whom, for what duration/reusability) and interactive Sign-In logs (what IP, ASN, and device used that TAP and immediately opened My Sign-Ins).',
      'Alert strictly on reusable TAPs, long-lived TAPs exceeding one hour, TAPs issued targeting privileged admin roles or executives, and any TAP redeemed outside corporate managed IPs.'
    ],
    scenario: 'At 21:42 UTC, a helpdesk account creates a reusable 8-hour Temporary Access Pass targeting cto@contoso-demo.invalid (logged in AuditLogs). Six minutes later, 203.0.113.133 redeems the TAP, accesses My Sign-Ins, and adds a new Authenticator app. Merging AuditLogs and Sign-In JSON in AuditVane triggers AV-004, AV-006, and AV-011—exposing a social-engineering helpdesk reset before morning.',
    fieldTable: [
      ['AuditLogs TAP creation event', 'Admin issued Temporary Access Pass', 'Unexpected issuer, off-hours, or exec target'],
      ['isUsableOnce = false / lifetime', 'Reusable or long-duration TAP policy', 'Enables repeated bypass across attacker tools'],
      ['InitiatedBy.user (helpdesk/admin)', 'Issuer account authorizing recovery', 'Check issuer for compromise or vishing'],
      ['authenticationMethod = Temporary Access Pass', 'Sign-In fulfilled directly via TAP', 'Foreign IP redeeming TAP = urgent takeover'],
      ['appDisplayName = My Sign-Ins', 'Security-info portal opened right after', 'Leads straight to rogue MFA/passkey persistence'],
      ['TargetResources role tier', 'Standard user vs Global Admin / Exec', 'Exec/Admin TAP issuance requires instant alert']
    ],
    comparisonTitle: 'Secure Onboarding TAP vs. Abused Recovery TAP',
    comparisonHeaders: ['Attribute', 'Expected Secure Onboarding', 'Abused / Vished TAP Takeover'],
    comparisonRows: [
      ['Usability & Lifetime', 'Single-use, 15–60 min max', 'Reusable or multi-hour lifetime'],
      ['Target Account', 'New hire or scheduled device swap', 'Executive, finance, or privileged admin off-hours'],
      ['Redemption IP / Device', 'Corporate office / compliant laptop', 'Foreign hosting VPS or unmanaged proxy'],
      ['Verification Control', 'Live video ID verification ticket', 'Unverified phone call / fake ticket']
    ],
    jsonTitle: 'Entra ID AuditLogs Temporary Access Pass Issuance JSON',
    jsonSample: '{\n  "id": "audit-tap-q57",\n  "activityDateTime": "2026-12-16T21:42:08Z",\n  "operationName": "User registered security info",\n  "result": "success",\n  "resultReason": "Admin added Temporary Access Pass (reusable, 480m)",\n  "initiatedBy": { "user": { "userPrincipalName": "helpdesk.03@contoso-demo.invalid", "ipAddress": "192.0.2.30" } },\n  "targetResources": [{ "userPrincipalName": "cto@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'A reusable 480-minute TAP issued off-hours targeting cto@contoso-demo.invalid should page SOC instantly—especially once correlated with an unmanaged redemption IP minutes later.'
    ],
    commandTitle: 'KQL Hunt for High-Risk TAP Issuance & Foreign Redemption',
    commandSample: '// Alert on Temporary Access Pass creation & redemption anomalies\nAuditLogs\n| where TimeGenerated > ago(14d) and (OperationName has_any ("Temporary Access Pass", "security info") and ResultDescription has "Temporary Access Pass")\n| extend Issuer=tostring(InitiatedBy.user.userPrincipalName), Target=tostring(TargetResources[0].userPrincipalName)\n| project TimeGenerated, Issuer, Target, OperationName, ResultDescription\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL TAP Creation Alert',
    commandOutputSample: 'TimeGenerated        Issuer                           Target                       ResultDescription\n-------------        ------                           ------                       -----------------\n2026-12-16T21:42:08Z helpdesk.03@contoso-demo.invalid cto@contoso-demo.invalid     Admin added Temporary Access Pass (reusable, 480m)',
    triageSteps: [
      'Merge Entra AuditLogs and Sign-In JSON exports inside AuditVane to track AV-004 and AV-011 sequences chronologically.',
      'Confirm out-of-band with the helpdesk issuer AND the target executive whether a genuine recovery ticket occurred.',
      'Delete the active TAP, revoke all user sessions, reset credentials, and purge any newly enrolled MFA/passkey method.',
      'Enforce single-use, short-lifetime TAP policy defaults and restrict privileged-user TAP issuance to senior admins only.'
    ],
    verificationChecklist: [
      'Deleted the unauthorized TAP and any MFA/FIDO2 method enrolled during its window.',
      'Verified issuer helpdesk account itself was not compromised via AiTM.',
      'Configured TAP Authentication Method policy to single-use and <=60 minutes.'
    ],
    pitfalls: [
      'Never grant broad Helpdesk Administrator roles ability to issue TAPs to Global Admins or C-suite accounts without Privileged Identity Management (PIM) approval.',
      'Remember that TAP satisfies strong MFA even if a user already has FIDO2 enrolled—making identity verification during helpdesk calls mission-critical.'
    ],
    faqs: [
      { q: 'Can a Temporary Access Pass bypass FIDO2 MFA requirements?', a: 'Yes by design—TAP satisfies strong MFA for onboarding or device recovery, which is why strict single-use policies and identity verification are mandatory.' },
      { q: 'Why monitor reusable TAP creations?', a: 'A single-use TAP breaks immediately after legitimate onboarding; a reusable multi-hour TAP allows an attacker to hijack multiple sessions across tools.' },
      { q: 'Which Entra admin role can issue TAPs?', a: 'Privileged Authentication Administrators (and Global Admins) can manage TAPs for all users, while Authentication Administrators can manage non-privileged users.' }
    ],
    relatedSlugs: [
      'fido2-passkey-registration-anomaly-hunting',
      'aadsts50079-security-info-registration-gate',
      'investigating-unauthorized-mfa-registration-security-info-changes'
    ]
  },
  {
    slug: 'mfa-fatigue-push-bombing-entra-log-hunting',
    layoutVariant: 'reference',
    seoTitle: 'MFA Fatigue Push-Bombing Log Guide',
    title: 'MFA Fatigue & Push-Bombing Detection Reference in Entra ID Sign-In Logs',
    description: 'Detect MFA fatigue push-bombing attacks in Entra ID sign-in logs by correlating AADSTS500121 denial storms, prompt cadence, and trailing approvals.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'MFA fatigue push bombing logs',
    mitreId: 'T1621',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-20',
    directAnswer: 'MFA fatigue (push bombing) floods a victim’s Authenticator app with repeated approval requests using an already-compromised password until they tap Approve. In Microsoft Entra ID Sign-In logs, spot push bombing via bursts of AADSTS500121 (declined or timed-out prompts) spaced 30–120 seconds apart—and alert immediately if an errorCode 0 follows from the same foreign IP or ASN.',
    intro: [
      'Even after Microsoft enabled Number Matching by default on Microsoft Authenticator, social-engineering crews still run MFA fatigue campaigns—bombarding employees off-hours via push notifications or phone callbacks until confusion, sleepiness, or a follow-up helpdesk impersonation call gets the victim to type the number or tap Approve.',
      'Crucially, every single push notification logged in Entra ID proves the adversary already knows the employee’s password. Detecting the denial storm in real time stops the compromise BEFORE the user caves in.'
    ],
    deepDive: [
      'Effective Entra push-bombing detections aggregate across 15-to-60-minute sliding windows rather than treating each 500121 failure separately. Count three key signals per UserPrincipalName + IPAddress: explicit declines ("user declined"), unanswered timeouts ("did not respond"), and mixed MFA challenge retries ending in errorCode 0.',
      'Remember that SMS and voice-call MFA fallbacks remain especially vulnerable to fatigue and telecom attacks; disabling legacy voice/SMS where possible and migrating privileged accounts to FIDO2 passkeys closes the door completely.'
    ],
    scenario: 'Between 01:02 and 01:17 UTC, an account manager (acct.mgr@contoso-demo.invalid) emits 14 AADSTS500121 events from 198.51.100.177—nine timeouts and five explicit declines—followed by one errorCode 0 at 01:18 UTC. Loading Entra JSON into AuditVane illuminates AV-006 and AV-009 immediately, pinpointing the exact moment fatigue broke down resistance so IR can kill the session before morning.',
    fieldTable: [
      ['status.errorCode = 500121 burst', 'Repeated denied/timed-out MFA prompts', '3+ in 15m flags push-bombing attack'],
      ['status.additionalDetails', 'User declined vs did not respond', 'Explicit decline = confirmed active attack'],
      ['Trailing errorCode = 0', 'Victim eventually approved prompt', 'Escalates ticket instantly to full takeover'],
      ['authenticationDetails[].authenticationMethod', 'Push, voice call, SMS, or TOTP', 'Reveals which factor was harassed'],
      ['ipAddress / ASN', 'External host generating push storm', 'VPS/proxy confirms non-employee origin'],
      ['createdDateTime cadence', '30–120s spacing between requests', 'Classic automated/manual fatigue rhythm']
    ],
    comparisonTitle: 'Single Accidental Denial vs. MFA Fatigue Campaign',
    comparisonHeaders: ['Metric', 'Accidental Mistap / Forgotten Phone', 'Active Push-Bombing Campaign'],
    comparisonRows: [
      ['Prompt Count', '1–2 prompts total', '5–30+ prompts in 15–60 minutes'],
      ['Time of Day', 'Employee’s active workday', 'Frequently late night / early morning off-hours'],
      ['Source IP', 'Corporate egress or familiar home ISP', 'Foreign hosting VPS or anonymized proxy'],
      ['Required Response', 'Confirm with user if unexpected', 'Immediate password reset + session revoke + audit']
    ],
    jsonTitle: 'Entra ID MFA Fatigue Burst Sample (Peak Denial Record)',
    jsonSample: '{\n  "id": "signin-fatigue-r58",\n  "createdDateTime": "2026-12-16T01:15:40Z",\n  "userPrincipalName": "acct.mgr@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "198.51.100.177",\n  "conditionalAccessStatus": "failure",\n  "riskLevelDuringSignIn": "high",\n  "authenticationDetails": [\n    { "authenticationMethod": "Password", "succeeded": true, "authenticationStepResultDetail": "Correct password" },\n    { "authenticationMethod": "Mobile app notification", "succeeded": false, "authenticationStepResultDetail": "MFA denied; user declined the authentication." }\n  ],\n  "status": {\n    "errorCode": 500121,\n    "failureReason": "Authentication failed during strong authentication request.",\n    "additionalDetails": "MFA denied; user declined the authentication."\n  }\n}',
    jsonWalkthrough: [
      'A high-risk off-hours burst ending in "user declined" tells SOC two urgent facts immediately: the attacker possesses a working password, and the victim is actively pushing back right now.'
    ],
    commandTitle: 'KQL Detection Rule for MFA Push-Bombing Storms',
    commandSample: '// Alert on 3+ AADSTS500121 events in 30m and flag trailing errorCode 0 success\nSigninLogs\n| where TimeGenerated > ago(7d) and ResultType in ("500121", "0")\n| summarize Denials=countif(ResultType=="500121"), Approvals=countif(ResultType=="0"), Methods=make_set(AuthenticationDetails, 2) by UserPrincipalName, IPAddress, bin(TimeGenerated, 30m)\n| where Denials >= 3\n| order by Approvals desc, Denials desc',
    commandOutputTitle: 'Sample KQL Fatigue Storm Alert',
    commandOutputSample: 'TimeGenerated        UserPrincipalName              IPAddress       Denials Approvals\n-------------        -----------------              ---------       ------- ---------\n2026-12-16T01:00:00Z acct.mgr@contoso-demo.invalid  198.51.100.177  14      1',
    triageSteps: [
      'Load Entra Sign-In JSON exports into AuditVane and inspect AV-006 events for clustered 500121 denials.',
      'Check if any errorCode 0 occurred from the same IP or ASN immediately after the denial storm.',
      'Reset the password and revoke sessions IMMEDIATELY—even if the user blocked every single prompt.',
      'Call the employee to rule out concurrent helpdesk vishing, and upgrade Authenticator policy to FIDO2 where possible.'
    ],
    verificationChecklist: [
      'Password rotated and active sessions revoked cleanly.',
      'Verified zero rogue MFA methods (AV-004) or inbox rules (AV-001) existed if a trailing 0 fired.',
      'Confirmed Authenticator Number Matching + App/Location Context enabled tenant-wide.'
    ],
    pitfalls: [
      'Never assume Microsoft’s default Number Matching ends MFA fatigue completely—vishing operators routinely stay on the phone reading victims the digits.',
      'Voice-call and SMS MFA fallback paths should be disabled for privileged accounts.'
    ],
    faqs: [
      { q: 'Should SOC reset a password even if the user rejected every MFA push?', a: 'Yes! Reaching AADSTS500121 proves the attacker supplied the correct password, so failing to rotate leaves the door open to repeated harassment.' },
      { q: 'How does Number Matching + Geographic Context help?', a: 'Showing the requesting app name, map location, and required 2-digit number stops accidental single-tap approvals.' },
      { q: 'What eliminates push bombing entirely?', a: 'Removing push/SMS/voice options in favor of Phishing-Resistant MFA (FIDO2 passkeys or Windows Hello for Business).' }
    ],
    relatedSlugs: [
      'aadsts500121-mfa-failed-declined-fatigue-logs',
      'aadsts50074-strong-auth-mfa-required-triage',
      'fido2-passkey-registration-anomaly-hunting'
    ]
  },
  {
    slug: 'ropc-resource-owner-password-grant-hunting',
    layoutVariant: 'walkthrough',
    seoTitle: 'ROPC Password Grant Abuse Hunting Guide',
    title: 'ROPC Grant Abuse Hunting: Detecting Resource Owner Password Flows in Entra',
    description: 'Hunt OAuth 2.0 ROPC (Resource Owner Password Credentials) sign-ins in Entra ID logs to spot MFA-bypass attempts, password sprays, and legacy scripts.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'ROPC Entra sign-in hunting',
    mitreId: 'T1078',
    relatedRules: ['AV-002', 'AV-003', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-17',
    updated: '2026-12-20',
    directAnswer: 'The OAuth 2.0 Resource Owner Password Credentials (ROPC) grant submits raw username and password strings straight to the token endpoint without a browser—bypassing interactive MFA prompts completely when unblocked. In Entra ID logs, hunt authenticationProtocol = ropc across both failures (sprays) and errorCode 0 successes (unprotected single-factor account takeovers).',
    intro: [
      'Microsoft strongly advises against OAuth 2.0 ROPC flows because they force applications to handle raw employee passwords directly and cannot render interactive MFA, Terms of Use, or FIDO2 screens. Whenever an organization fails to block legacy authentication and ROPC via Conditional Access, attackers treat ROPC endpoints like an express lane straight past push MFA.',
      'Even in tenants that DO enforce MFA on ROPC—causing attempts to stall with AADSTS50074 or AADSTS53003—attackers still aim automated password sprays at ROPC endpoints to test leaked password lists quietly against cloud-only accounts.'
    ],
    deepDive: [
      'Inside raw Entra ID Sign-In JSON, filter specifically for authenticationProtocol == "ropc" (often paired with clientAppUsed = Mobile Apps and Desktop clients or Other clients). Notice how dangerous a silent ROPC login looks: errorCode 0, singleFactorAuthentication, and programmatic User-Agents like python-requests or curl.',
      'Always inventory legitimate service accounts relying on ROPC (old monitoring scripts or synthetic probe tools) so they can migrate to client-credentials certificates or Managed Identities—clearing the way to block ROPC completely.'
    ],
    scenario: 'A weekly Entra audit inside AuditVane spots 420 authenticationProtocol = ropc events over six hours from 192.0.2.248 targeting Microsoft Office and Azure CLI app IDs. Nearly all failed with AADSTS50126, yet one non-MFA service mailbox (alerts.legacy@contoso-demo.invalid) returned errorCode 0 with singleFactorAuthentication. IR revokes the mailbox session, upgrades its password, and enforces Block Legacy Auth + MFA across all accounts.',
    fieldTable: [
      ['authenticationProtocol = ropc', 'Direct raw username/password OAuth flow', 'Prime password-spray & MFA-bypass vector'],
      ['authenticationRequirement = singleFactorAuthentication', 'MFA not enforced on session', 'Critical if errorCode 0 from external IP'],
      ['status.errorCode = 0 / 50074', 'Succeeded vs stopped at MFA policy', '50074 confirms valid password on ROPC'],
      ['userAgent', 'Script library firing ROPC grant', 'python-requests, curl, PowerShell (AV-003)'],
      ['clientAppUsed', 'Often Other clients or Desktop clients', 'Pairs with AV-002 legacy-auth detection'],
      ['appId / appDisplayName', 'Public client ID abused in grant', 'Office / Azure CLI / Graph CLI IDs common']
    ],
    comparisonTitle: 'Legacy Synthetic Monitor vs. Malicious ROPC Abuse',
    comparisonHeaders: ['Signal', 'Old Monitoring Script (Tech Debt)', 'External ROPC Spray / Bypass'],
    comparisonRows: [
      ['Source IP', 'Static corporate monitoring server IP', 'External VPS or rotating residential proxy'],
      ['Target Accounts', '1 dedicated synthetic test mailbox', 'Dozens of workforce users or service accounts'],
      ['Outcome Codes', 'Steady errorCode 0 on known schedule', 'Heavy 50126 wave + rare 50074/53003/0 hits'],
      ['Fix', 'Migrate to Managed Identity / cert auth', 'Block via CA; reset every valid-password target']
    ],
    jsonTitle: 'Entra ID ROPC Single-Factor Takeover JSON Event',
    jsonSample: '{\n  "id": "signin-ropc-s59",\n  "createdDateTime": "2026-12-17T04:11:29Z",\n  "userPrincipalName": "alerts.legacy@contoso-demo.invalid",\n  "appDisplayName": "Microsoft Office",\n  "ipAddress": "192.0.2.248",\n  "authenticationProtocol": "ropc",\n  "authenticationRequirement": "singleFactorAuthentication",\n  "userAgent": "python-requests/2.32.3",\n  "conditionalAccessStatus": "notApplied",\n  "status": { "errorCode": 0 }\n}',
    jsonWalkthrough: [
      'ROPC + singleFactorAuthentication + python-requests/2.32.3 + conditionalAccessStatus = notApplied exposes the exact blind spot attackers love: a legacy exception granting silent mailbox access.'
    ],
    commandTitle: 'KQL Hunt for All ROPC Authentication Activity',
    commandSample: '// Inventory every ROPC attempt across failures and successes\nSigninLogs\n| where TimeGenerated > ago(14d) and AuthenticationProtocol == "ropc"\n| summarize Attempts=count(), Successes=countif(ResultType=="0"), ValidMFA=countif(ResultType in ("50074","50076","53003")), BadPwd=countif(ResultType=="50126"), DistinctUsers=dcount(UserPrincipalName) by IPAddress, AppDisplayName\n| order by Successes desc, ValidMFA desc, Attempts desc',
    commandOutputTitle: 'Sample KQL ROPC Abuse Summary',
    commandOutputSample: 'IPAddress       AppDisplayName   Attempts Successes ValidMFA BadPwd DistinctUsers\n---------       --------------   -------- --------- -------- ------ -------------\n192.0.2.248     Microsoft Office 420      1         2        417    210',
    triageSteps: [
      'Export Entra Sign-In JSON logs into AuditVane and filter AV-002 / AV-003 alongside authenticationProtocol = ropc.',
      'Investigate every external errorCode 0 success immediately—and reset passwords for every 50074/50076/53003 hit.',
      'Migrate remaining internal ROPC scripts to certificate-based app auth, Managed Identities, or Workload Identity Federation.',
      'Enforce Conditional Access requiring MFA across all apps (with zero legacy service-account exclusions) so ROPC fails closed.'
    ],
    verificationChecklist: [
      'Confirmed zero external errorCode 0 logins occurred over authenticationProtocol = ropc.',
      'Rotated passwords for every valid-password ROPC probe (50074/50076/53003).',
      'Removed legacy CA exclusions allowing single-factor ROPC logins.'
    ],
    pitfalls: [
      'Remember that Conditional Access Block Legacy Authentication blocks IMAP/POP/SMTP, yet some modern-endpoint ROPC requests appear under Mobile Apps and Desktop clients—always require MFA universally rather than relying only on legacy-client filters.',
      'Do not leave forgotten monitoring accounts excluded from MFA indefinitely.'
    ],
    faqs: [
      { q: 'Does ROPC bypass MFA automatically?', a: 'Only if MFA is not required by Conditional Access or per-user enforcement for that account/app; when MFA is enforced, ROPC cannot satisfy interactive challenges and fails with 50074.' },
      { q: 'Why do attackers still spray passwords via ROPC if MFA blocks it?', a: 'Because 50074 vs 50126 error codes still reveal which accounts have valid passwords, letting attackers pivot to AiTM phishing or MFA fatigue.' },
      { q: 'What replaces ROPC safely for automation?', a: 'OAuth 2.0 client-credentials flow using certificates or Managed Identities / Workload Identity Federation—never raw user passwords.' }
    ],
    relatedSlugs: [
      'aadsts50126-invalid-credentials-spray-hunting',
      'aadsts530035-security-defaults-block-hunting',
      'aadsts50056-invalid-null-password-entra-logs'
    ]
  },
  {
    slug: 'password-spray-smart-lockout-entra-triage',
    layoutVariant: 'hunting',
    seoTitle: 'Password Spray & Smart Lockout Triage',
    title: 'Password Spray & Smart Lockout Triage Guide for Microsoft Entra ID Logs',
    description: 'Execute end-to-end password-spray and Smart Lockout triage in Entra ID logs—linking 50126, 50053, and 50034 waves straight to 50074/0 compromises.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'password spray smart lockout triage',
    mitreId: 'T1110',
    relatedRules: ['AV-006', 'AV-009', 'AV-002'],
    readTime: '8 min read',
    published: '2026-12-17',
    updated: '2026-12-20',
    directAnswer: 'Effective password-spray triage in Microsoft Entra ID connects three log phases across ASNs and User-Agents—not raw failure counts: Phase 1 reconnaissance (AADSTS50034), Phase 2 distributed spraying/lockout (AADSTS50126 and AADSTS50053), and Phase 3 valid-password breakthroughs (AADSTS50074, 50076, 50079, 53003, or errorCode 0). Every Phase 3 account demands immediate password reset.',
    intro: [
      'Commodity password sprays strike almost every Microsoft 365 tenant weekly. When defenders triage sprays merely by checking whether Smart Lockout (50053) held or summing total 50126 counts, they miss the single question that actually prevents a breach: did ANY user’s password match during that wave?',
      'A disciplined three-phase triage model turns thousands of messy rows inside Entra Sign-In JSON exports into a fast, repeatable incident workflow inside AuditVane and Microsoft Sentinel.'
    ],
    deepDive: [
      'Because modern spray botnets rotate across hundreds of residential proxy IPs to keep per-IP counts tiny, always aggregate campaigns by AutonomousSystemNumber, AuthenticationProtocol, AppId, and UserAgent—never solely by IPAddress. Grouping across ASNs stitches seemingly disconnected single attempts back into one coherent campaign timeline.',
      'Once campaign identifiers are pinned down, sweep both interactive SigninLogs and AADNonInteractiveUserSignInLogs backward 7 days for any 50074, 50076, 50079, 53003, 50144, 50055, or 0 hit originating from the same cluster.'
    ],
    scenario: 'Monday morning dashboards show 1,450 failed logins across 48 rotating proxy IPs belonging to two hosting ASNs. Loading the Entra JSON export into AuditVane illuminates AV-002, AV-006, and AV-009. Grouping by ASN stitches 62 AADSTS50034 misses, 1,355 AADSTS50126 bad passwords, and 31 AADSTS50053 lockouts directly to TWO breakthrough accounts—one hitting AADSTS50074 and one hitting AADSTS53003—allowing SOC to rotate both compromised passwords before attackers returned.',
    fieldTable: [
      ['Phase 1: AADSTS50034', 'Invalid username guesses (recon)', 'Reveals spray wordlist & early campaign ASN'],
      ['Phase 2: AADSTS50126 / 50053', 'Bad password wave & Smart Lockout', 'Measures spray scale & targeted exec accounts'],
      ['Phase 3: 50074 / 50076 / 50079', 'Password valid, stopped at MFA/enroll', 'URGENT password reset required immediately'],
      ['Phase 3: 53003 / 50055 / 50144', 'Valid pwd hit CA block or expiry', 'Check authenticationDetails[] & rotate pwd'],
      ['Phase 3: errorCode 0', 'Complete sign-in breach', 'Critical IR: revoke, reset, audit UAL/MFA/OAuth'],
      ['autonomousSystemNumber', 'Groups rotating proxy IPs cleanly', 'Defeats per-IP threshold evasion']
    ],
    comparisonTitle: 'Three-Phase Password Spray Triage Matrix in Entra ID',
    comparisonHeaders: ['Campaign Phase', 'Entra status.errorCode', 'Analyst Priority & Action'],
    comparisonRows: [
      ['Phase 1 — Enumeration', '50034, 50056', 'Extract ASN/UA/AppId; pivot immediately to Phase 2–3'],
      ['Phase 2 — Spray / Lockout', '50126, 50053', 'Verify legacy auth blocked; tune Smart Lockout'],
      ['Phase 3 — Valid Password Hit', '50074, 50076, 50079, 53003, 50055, 50144', 'Reset password immediately even without errorCode 0'],
      ['Phase 3 — Full Compromise', '0 (from campaign ASN/UA)', 'Full IR: revoke sessions, purge MFA/rules/OAuth']
    ],
    jsonTitle: 'Representative Spray Campaign Summary Artifact (Entra Sign-In JSON)',
    jsonSample: '{\n  "id": "signin-spray-t60",\n  "createdDateTime": "2026-12-17T07:45:12Z",\n  "userPrincipalName": "billing.lead@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "198.51.100.250",\n  "autonomousSystemNumber": 64496,\n  "authenticationProtocol": "ropc",\n  "riskLevelDuringSignIn": "medium",\n  "authenticationDetails": [\n    { "authenticationMethod": "Password", "succeeded": true, "authenticationStepResultDetail": "Correct password" }\n  ],\n  "status": {\n    "errorCode": 50074,\n    "failureReason": "Strong Authentication is required."\n  }\n}',
    jsonWalkthrough: [
      'Out of 1,450 spray events on ASN 64496, this single AADSTS50074 record on billing.lead@contoso-demo.invalid is the needle in the haystack requiring immediate same-day remediation.'
    ],
    commandTitle: 'KQL Unified Three-Phase Password Spray Triage Query',
    commandSample: '// Group distributed sprays by ASN + Protocol and surface breakthrough accounts immediately\nSigninLogs\n| where TimeGenerated > ago(24h) and ResultType in ("50034","50126","50053","50074","50076","50079","53003","0")\n| summarize Enum50034=countif(ResultType=="50034"), Bad50126=countif(ResultType=="50126"), Lock50053=countif(ResultType=="50053"), Breakthroughs=make_set_if(strcat(UserPrincipalName, ":", ResultType), ResultType in ("50074","50076","50079","53003","0"), 15), DistinctIPs=dcount(IPAddress) by AutonomousSystemNumber, AuthenticationProtocol\n| where Bad50126 >= 20 or Enum50034 >= 20\n| order by array_length(Breakthroughs) desc, Bad50126 desc',
    commandOutputTitle: 'Sample KQL Three-Phase Triage Summary',
    commandOutputSample: 'AutonomousSystemNumber Protocol Enum50034 Bad50126 Lock50053 Breakthroughs                          DistinctIPs\n---------------------- -------- --------- -------- --------- -------------                          -----------\n64496                  ropc     62        1355     31        ["billing.lead@contoso-demo.invalid:50074"] 48',
    triageSteps: [
      'Export Entra Sign-In JSON logs and drop into AuditVane to surface AV-002, AV-006, and AV-009 findings together.',
      'Stitch rotating proxy IPs into campaigns by grouping on AutonomousSystemNumber, AuthenticationProtocol, and UserAgent.',
      'Immediately isolate every Phase 3 breakthrough user (50074, 50076, 50079, 53003, 50055, 50144, and 0) inside the campaign.',
      'Reset passwords for valid-password hits, run full IR on any errorCode 0, and confirm Smart Lockout sits stricter than AD lockout.'
    ],
    verificationChecklist: [
      'All Phase 3 valid-password breakthrough accounts received mandatory password resets.',
      'Zero active sessions or unauthorized inbox rules persisted on any errorCode 0 hit.',
      'Legacy authentication, ROPC single-factor gaps, and weak banned passwords remediated.'
    ],
    pitfalls: [
      'Never tune spray detections solely around single-IP failure thresholds—residential proxies keep per-IP hit counts deliberately tiny.',
      'Remember that Smart Lockout (50053) masks password validity during cooldown; re-check surrounding 50074/50076 rows carefully.'
    ],
    faqs: [
      { q: 'Why group password sprays by ASN instead of IP address?', a: 'Botnets distribute guesses across dozens of rotating residential proxy IPs; grouping by AutonomousSystemNumber exposes the underlying campaign cleanly.' },
      { q: 'Which Entra error codes require password reset after a spray?', a: 'Any 50074, 50076, 50079, 50055, 50144, 0, or valid-password 53003 hit originating from the spraying ASN confirms the password matched and requires rotation.' },
      { q: 'How do Smart Lockout thresholds interact with hybrid AD?', a: 'Always configure Entra Smart Lockout stricter than on-premises AD lockout so external cloud sprays trigger cloud cooldown before locking employees out of AD.' }
    ],
    relatedSlugs: [
      'aadsts50053-entra-smart-lockout-forensics',
      'aadsts50126-invalid-credentials-spray-hunting',
      'aadsts50074-strong-auth-mfa-required-triage'
    ]
  }
];

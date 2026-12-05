export const PILLAR_3_POSTS = [
  {
    slug: 'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
    title: 'How to Detect AiTM & Evilginx Phishing in Microsoft Entra ID Sign-In Logs',
    description: 'Spot Adversary-in-the-Middle (AiTM) reverse-proxy phishing and stolen MFA session cookie replay in Entra ID Sign-In JSON exports and Purview logs.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'detect AiTM Evilginx Entra ID logs',
    mitreId: 'T1557 / T1550.004',
    readTime: '9 min read',
    published: '2026-11-18',
    updated: '2026-12-05',
    directAnswer: 'AiTM phishing kits like Evilginx and Tycoon 2FA capture valid session cookies even when MFA succeeds, leaving three signature clues in Entra ID Sign-In logs: anomalous proxy/hosting IPs (often paired with scripted user-agents like axios or python-requests), a sudden IP/ASN switch sharing the same SessionId, and immediate post-login My Sign-Ins MFA registrations.',
    intro: 'Traditional MFA protects against password theft, not Adversary-in-the-Middle reverse proxies that sit transparently between your employee and login.microsoftonline.com. When the victim completes an Authenticator push, the attacker captures the resulting ESTSAUTH / ESTSAUTHPERSISTENT cookies and replays them straight into Exchange Online.',
    deepDive: 'Look closely at the sequence across Entra Interactive Sign-In logs, Entra Audit logs, and Purview UAL: first a sign-in from a VPS/residential proxy ASN with high riskLevelDuringSignIn or unusual userAgent (like Linux/HeadlessChrome or python-requests), followed seconds or minutes later by My Sign-Ins registration and Exchange rule edits sharing the same sessionId.',
    fieldTable: [
      ['ipAddress / ASN', 'VPS hosting or residential proxy egress', 'Mismatches victim’s corporate or home ISP'],
      ['userAgent', 'python-requests, axios, HeadlessChrome, Edge/18', 'AiTM cookie-replay automation artifacts'],
      ['appDisplayName = My Sign-Ins', 'Account security settings portal opened', 'Immediately precedes rogue MFA device registration'],
      ['deviceDetail.isCompliant = false', 'Unmanaged Linux/Windows browser context', 'Bypasses weak CA rules lacking device compliance']
    ],
    jsonTitle: 'AiTM Replay Indicators in Entra ID Sign-In Log',
    jsonSample: '{\n  "createdDateTime": "2026-12-02T14:11:18Z",\n  "userPrincipalName": "hr.lead@contoso-demo.invalid",\n  "appDisplayName": "My Sign-Ins",\n  "ipAddress": "194.26.135.210",\n  "userAgent": "python-requests/2.32.3",\n  "riskLevelDuringSignIn": "high",\n  "conditionalAccessStatus": "success",\n  "status": { "errorCode": 0 }\n}',
    commandTitle: 'Export Entra Sign-In & Risk Events for AuditVane Analysis',
    commandSample: 'Connect-MgGraph -Scopes "AuditLog.Read.All"\n$signins = Get-MgAuditLogSignIn -Filter "userPrincipalName eq \'hr.lead@domain.com\'" -Top 500\n@{ value = $signins } | ConvertTo-Json -Depth 10 | Out-File .\\Entra_SignIns.json -Encoding utf8',
    triageSteps: [
      'Export the affected user’s Entra ID Sign-In JSON and Entra Audit logs and drop them into AuditVane.',
      'Check AV-003 (programmatic user-agents), AV-004 (MFA registration), AV-006 (risky sign-ins), and AV-009 (geo-velocity).',
      'Revoke all active tokens with Revoke-MgUserSignInSession and remove unauthorized MFA devices.',
      'Upgrade high-risk groups to phishing-resistant MFA (FIDO2 passkeys or Windows Hello for Business).'
    ],
    pitfalls: 'Waiting for Identity Protection "Unfamiliar sign-in properties" alerts can miss fast AiTM replays by 15–60 minutes, whereas raw Sign-In JSON inspection exposes the anomaly immediately.',
    faqs: [
      { q: 'Why does MFA show as Satisfied during an AiTM breach?', a: 'Because the victim genuinely approved the MFA prompt on their phone while proxied through the attacker’s AiTM server.' },
      { q: 'Does conditionalAccessStatus = success mean the login was safe?', a: 'No! It only means the user satisfied existing Conditional Access policies (such as password + push MFA) without requiring compliant devices or FIDO2.' },
      { q: 'How does AuditVane detect AiTM activity?', a: 'AuditVane correlates scripted user-agents (AV-003), MFA tampering (AV-004), CA/risk flags (AV-006), and multi-country IP hops (AV-009) across merged Entra and Purview files.' }
    ],
    relatedSlugs: [
      'spotting-suspicious-user-agents-python-axios-curl-in-entra-logs',
      'investigating-unauthorized-mfa-registration-security-info-changes',
      'primary-refresh-token-prt-and-session-cookie-replay-indicators'
    ]
  },
  {
    slug: 'entra-id-sign-in-error-codes-50126-50074-50076-53003-cheat-sheet',
    title: 'Entra ID Sign-In Error Codes Cheat Sheet: 50126, 50074, 50076, 53003 & More',
    description: 'Decode common Microsoft Entra ID sign-in status.errorCode numbers in DFIR investigations to separate failed password sprays from MFA stalls and CA blocks.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'Entra ID sign-in error codes 50074 50076 53003',
    mitreId: 'T1110 / T1078',
    readTime: '7 min read',
    published: '2026-11-19',
    updated: '2026-12-05',
    directAnswer: 'In Microsoft Entra ID Sign-In logs, errorCode 0 means authentication succeeded, 50126 means invalid username or password, 50074 and 50076 mean the password succeeded and MFA was prompted (confirming valid password compromise if from an attacker IP!), and 53003 means Conditional Access blocked the login.',
    intro: 'Every Entra ID sign-in JSON record includes status.errorCode. Misreading 50074 or 50076 as "harmless blocked logins" is one of the most dangerous SOC blind spots: when an attacker IP triggers 50074/50076, it proves the attacker already has the victim’s correct password and reached the MFA gate.',
    deepDive: 'AuditVane automatically translates major Entra error codes inline inside the Status column and triggers AV-006 whenever 50126 bursts, 50074/50076 MFA challenges, or 53003 Conditional Access blocks appear in your dataset.',
    fieldTable: [
      ['0', 'Authentication succeeded', 'Verify IP/ASN/device if unexpected'],
      ['50126', 'Invalid username or password', 'High volume = password spray / brute force'],
      ['50074 / 50076', 'Strong auth (MFA) required', 'Attacker IP + 50074 = PASSWORD COMPROMISED'],
      ['50079', 'User must register security info', 'Risk of attacker completing MFA onboarding'],
      ['50053', 'Account locked (Smart Lockout)', 'Active brute force / spray against UPN'],
      ['53003 / 530032', 'Blocked by Conditional Access', 'CA saved the account—still reset password!'],
      ['70043 / 700082', 'CA sign-in frequency / token expired', 'Stale stolen token retry indicator']
    ],
    jsonTitle: 'Entra 50074 MFA Challenge Event',
    jsonSample: '{\n  "userPrincipalName": "controller@contoso-demo.invalid",\n  "ipAddress": "194.26.135.210",\n  "conditionalAccessStatus": "failure",\n  "status": {\n    "errorCode": 50074,\n    "failureReason": "Strong Authentication is required."\n  }\n}',
    commandTitle: 'KQL Hunt for Password-Compromised Accounts Stopped at MFA (50074/50076)',
    commandSample: 'SigninLogs\n| where ResultType in ("50074", "50076", "53003")\n| summarize Attempts=count(), IPs=make_set(IPAddress), Locations=make_set(Location) by UserPrincipalName\n| order by Attempts desc',
    triageSteps: [
      'Never ignore repeated 50074, 50076, or 53003 events from foreign IPs—the attacker already has a working password.',
      'Load Entra Sign-In JSON exports into AuditVane to surface AV-006 error code events automatically.',
      'Force immediate password reset for any user whose account generated 50074/50076/53003 from attacker infrastructure.'
    ],
    pitfalls: '50074 also occurs normally when a legitimate employee signs in from a new browser before completing MFA—always pair errorCode inspection with client IP/ASN and whether a 0 Success event followed seconds later.',
    faqs: [
      { q: 'Does Error 50074 mean the attacker bypassed MFA?', a: 'No, 50074 means Entra paused and demanded MFA—so the password was valid, and you must check if errorCode 0 followed.' },
      { q: 'What is the difference between 50074 and 50076?', a: '50074 indicates MFA was generally required for the user/app, while 50076 means a Conditional Access or location/risk policy specifically triggered the MFA challenge.' },
      { q: 'Which error code means Conditional Access blocked the login?', a: 'Error 53003 (and 530032 for certain security defaults/custom policies).' }
    ],
    relatedSlugs: [
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'conditional-access-status-failure-success-notapplied-forensic-guide',
      'interactive-vs-non-interactive-entra-sign-in-logs-in-investigations'
    ]
  },
  {
    slug: 'interactive-vs-non-interactive-entra-sign-in-logs-in-investigations',
    title: 'Interactive vs. Non-Interactive Entra ID Sign-In Logs in Breach Investigations',
    description: 'Understand why attackers vanish from standard Entra Interactive Sign-In views and how Non-Interactive token refreshes reveal ongoing cookie replay.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'interactive vs non-interactive Entra sign-in logs',
    mitreId: 'T1550.001 / T1528',
    readTime: '7 min read',
    published: '2026-11-20',
    updated: '2026-12-05',
    directAnswer: 'Entra Interactive Sign-In logs record moments when a user actively enters credentials or approves MFA, whereas Non-Interactive Sign-In logs capture silent OAuth refresh-token renewals by desktop apps, scripts, and stolen AiTM sessions. Checking only Interactive logs often hides weeks of silent attacker mailbox access.',
    intro: 'A recurring blind spot during cloud triage is opening the default Entra Sign-in logs blade, seeing only one clean interactive login from the corporate office, and closing the ticket—while the attacker silently mints new Exchange and Graph access tokens every hour inside the Non-Interactive tab.',
    deepDive: 'When you export Non-Interactive sign-in logs via Microsoft Graph (signInEventTypes eq \'nonInteractiveUser\') or Sentinel AADNonInteractiveUserSignInLogs, you catch silent token replays, desktop app token theft, and automated script renewals.',
    fieldTable: [
      ['Interactive Sign-Ins', 'Password, FIDO2, or MFA UI prompt', 'Initial compromise or AiTM lure capture'],
      ['Non-Interactive User Sign-Ins', 'Silent refresh token -> new access token', 'Shows post-compromise dwell time & replays'],
      ['Service Principal Sign-Ins', 'App-only client secret / cert auth', 'Tracks daemon & compromised app usage'],
      ['Managed Identity Sign-Ins', 'Azure VM/Function token requests', 'Cloud lateral movement hunting']
    ],
    jsonTitle: 'Non-Interactive Token Refresh JSON Record',
    jsonSample: '{\n  "isInteractive": false,\n  "createdDateTime": "2026-12-02T16:40:12Z",\n  "userPrincipalName": "hr.lead@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "194.26.135.210",\n  "userAgent": "axios/1.7.7",\n  "status": { "errorCode": 0 }\n}',
    commandTitle: 'Export Both Interactive & Non-Interactive Sign-Ins via Graph',
    commandSample: 'Get-MgAuditLogSignIn -Filter "userPrincipalName eq \'victim@domain.com\' and (signInEventTypes/any(t: t eq \'interactiveUser\') or signInEventTypes/any(t: t eq \'nonInteractiveUser\'))" -Top 500',
    triageSteps: [
      'Always export both Interactive and Non-Interactive Entra sign-in logs during account compromise checks.',
      'Merge both JSON exports into AuditVane to reveal silent hourly token refreshes from suspicious IPs.',
      'Pivot on sessionId from any suspicious Non-Interactive record back to the original Interactive authentication.'
    ],
    pitfalls: 'Entra Portal hides Non-Interactive sign-ins behind a separate tab ("User sign-ins (non-interactive)"), causing analysts who only click Download on the first tab to miss half the evidence.',
    faqs: [
      { q: 'Does AuditVane parse Non-Interactive Entra Sign-In JSON exports?', a: 'Yes! AuditVane parses Interactive, Non-Interactive, and Service Principal Entra sign-in JSON arrays identically.' },
      { q: 'Why do Non-Interactive logs have huge volume?', a: 'Outlook, Teams, OneDrive, and Office silently refresh tokens in the background dozens of times per day per employee.' },
      { q: 'Can Conditional Access block Non-Interactive refresh tokens?', a: 'Yes—Continuous Access Evaluation (CAE) and sign-in frequency policies force re-evaluation when risk or IP/location policies trigger.' }
    ],
    relatedSlugs: [
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'decoding-sessionid-and-correlationid-across-purview-and-entra-logs',
      'primary-refresh-token-prt-and-session-cookie-replay-indicators'
    ]
  },
  {
    slug: 'spotting-suspicious-user-agents-python-axios-curl-in-entra-logs',
    title: 'Spotting Suspicious User-Agents (python-requests, axios, curl) in Entra ID Logs',
    description: 'Identify AiTM cookie replay and automated BEC scripts by hunting scripted UserAgent strings inside Entra Sign-In JSON and Purview AuditData.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'suspicious user agents Entra ID logs',
    mitreId: 'T1550.001 / T1071.001',
    readTime: '6 min read',
    published: '2026-11-21',
    updated: '2026-12-05',
    directAnswer: 'Legitimate Office and browser users generate standard Chrome, Edge, Safari, or Outlook client strings—whereas AiTM post-exploitation toolkits and credential harvesters routinely leave python-requests, axios, node-fetch, Go-http-client, curl, Boto3, or outdated Edge/18 spoofs in Entra userAgent and Purview ExtendedProperties.UserAgent.',
    intro: 'While advanced attackers sometimes spoof modern Edge user-agents, a remarkable percentage of automated BEC tools, phishing verification bots, and token-replay scripts hit Microsoft endpoints with default HTTP client library headers intact.',
    deepDive: 'AuditVane rule AV-003 scans every loaded event across both Entra Sign-In userAgent and Purview AuditData.ExtendedProperties.UserAgent for known scripting, testing, and legacy spoof signatures so you catch automated abuse on sight.',
    fieldTable: [
      ['python-requests / aiohttp', 'Python HTTP automation libraries', 'Common in custom token replay & mailbox dumpers'],
      ['axios / node-fetch', 'Node.js scripts (often Tycoon/Evilginx helpers)', 'Frequent in JavaScript BEC automation kits'],
      ['Go-http-client', 'Compiled Go offensive tooling', 'Seen in credential spray & Graph enumerators'],
      ['Edge/18. or MSIE 11', 'Deprecated browser tokens', 'Hardcoded static UA strings inside older kits']
    ],
    jsonTitle: 'Scripted UserAgent Inside Purview ExtendedProperties',
    jsonSample: '{\n  "Operation": "UserLoggedIn",\n  "UserId": "finance.director@contoso-demo.invalid",\n  "ClientIP": "185.220.101.45",\n  "ExtendedProperties": [\n    { "Name": "UserAgent", "Value": "axios/1.7.7" },\n    { "Name": "RequestType", "Value": "OAuth2:Token" }\n  ]\n}',
    commandTitle: 'KQL Query for Programmatic User-Agents in Entra Sign-Ins',
    commandSample: 'SigninLogs\n| where UserAgent has_any ("python", "axios", "curl", "go-http", "node-fetch", "postman", "powershell", "boto3")\n| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, UserAgent, ResultType',
    triageSteps: [
      'Load Entra Sign-In JSON or Purview CSV into AuditVane and check AV-003 Critical findings.',
      'Distinguish approved DevOps automation/CI runners (e.g., authorized Terraform/Graph scripts) from user mailbox UPNs.',
      'Pivot on the IP address and SessionId tied to that UserAgent to find every accessed message or rule change.'
    ],
    pitfalls: 'Some legitimate IT administration scripts (using PowerShell MSGraph or curl health monitors) emit scripted user-agents under service accounts—never ignore them on standard employee interactive UPNs.',
    faqs: [
      { q: 'Where are User-Agents hidden inside Purview UAL CSV files?', a: 'Inside the nested AuditData JSON under ExtendedProperties as an object {Name: "UserAgent", Value: "..."}, which AuditVane automatically flattens.' },
      { q: 'Can attackers fake a normal Chrome User-Agent?', a: 'Yes, which is why AV-003 works alongside IP/geo-velocity (AV-009) and behavioral rules (AV-001, AV-004).' },
      { q: 'Why does Edge/18 show up in phishing kits?', a: 'Many legacy phishing/replay frameworks still ship hardcoded legacy EdgeHTML/IE user-agent defaults.' }
    ],
    relatedSlugs: [
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'how-to-flatten-auditdata-json-in-microsoft-365-unified-audit-log-csv',
      'clientinfostring-values-in-exchange-online-audit-logs-explained'
    ]
  },
  {
    slug: 'investigating-unauthorized-mfa-registration-security-info-changes',
    title: 'Investigating Unauthorized MFA Registration & Security Info Changes in Entra Logs',
    description: 'Catch attacker persistence via My Sign-Ins, Authenticator app additions, and phone/FIDO2 changes in Microsoft Entra Audit and Purview UAL logs.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'unauthorized MFA registration Entra audit log',
    mitreId: 'T1098.005',
    readTime: '7 min read',
    published: '2026-11-22',
    updated: '2026-12-05',
    directAnswer: 'Within minutes of stealing an AiTM session or compromised password, attackers navigate to My Sign-Ins to enroll their own phone number or Authenticator app—emitting "User registered security info" or "Admin registered security info" in Entra Audit Logs and Purview UAL. AuditVane rule AV-004 flags every security-info change as Critical.',
    intro: 'Why do attackers rush to enroll a brand-new MFA device right after landing in an employee’s session? Because once their phone or TOTP seed is registered, they can survive basic logouts and continuously approve MFA challenges cleanly without sending another phishing email.',
    deepDive: 'Inspect both activityDisplayName in Entra Audit logs and Operation in Purview UAL (RecordType 8) for "User registered security info", "Admin registered security info", "User deleted security info", and StrongAuthenticationMethod updates inside ModifiedProperties.',
    fieldTable: [
      ['User registered security info', 'User self-enrolled new MFA method', 'Critical if preceded by risky sign-in / AiTM IP'],
      ['Admin registered security info', 'Helpdesk/Admin enrolled MFA for user', 'Verify ticket or suspect admin account breach'],
      ['User deleted security info', 'Removed legitimate user MFA device', 'Often done to lock out victim or hide traces'],
      ['AdditionalDetails / ModifiedProperties', 'Names method type (Phone, App, FIDO2)', 'Identifies exact device to delete in cleanup']
    ],
    jsonTitle: 'Rogue MFA Registration in Entra Audit Logs',
    jsonSample: '{\n  "activityDateTime": "2026-12-02T14:12:50Z",\n  "activityDisplayName": "User registered security info",\n  "category": "UserManagement",\n  "result": "success",\n  "initiatedBy": { "user": { "userPrincipalName": "hr.lead@contoso-demo.invalid", "ipAddress": "194.26.135.210" } },\n  "targetResources": [{ "displayName": "Authenticator App - Pixel 8" }]\n}',
    commandTitle: 'Audit & Remove Rogue Authentication Methods via Microsoft Graph',
    commandSample: 'Get-MgUserAuthenticationMethod -UserId "hr.lead@domain.com" | Format-Table Id, @{N="Type";E={$_.AdditionalProperties["@odata.type"]}}\n# Delete rogue phone/authenticator method by ID:\nRemove-MgUserAuthenticationPhoneMethod -UserId "hr.lead@domain.com" -PhoneAuthenticationMethodId "<ID>"',
    triageSteps: [
      'Review AV-004 alerts in AuditVane to identify the exact timestamp and initiating IP of every MFA change.',
      'List all current authentication methods on the user via Get-MgUserAuthenticationMethod and verify each phone/device with the employee.',
      'Delete unrecognized methods, revoke refresh tokens, and require Conditional Access "Require phishing-resistant MFA" or TAP for re-registration.'
    ],
    pitfalls: 'Be especially vigilant when an attacker enrolls an obscure secondary SMS number or generic TOTP app while leaving the victim’s primary Microsoft Authenticator untouched—users will never notice the extra method during normal logins.',
    faqs: [
      { q: 'Can attackers register a new MFA method using only a stolen session cookie?', a: 'Yes, unless Conditional Access enforces device compliance, trusted location, or fresh phishing-resistant re-authentication for "Register security information" user actions.' },
      { q: 'Does Purview UAL also log MFA changes?', a: 'Yes, RecordType 8 (AzureActiveDirectory) captures security info registrations in Purview UAL as well as Entra Audit logs.' },
      { q: 'Why does AuditVane flag User deleted security info too?', a: 'Attackers occasionally delete legitimate MFA methods or replace phone numbers during takeover.' }
    ],
    relatedSlugs: [
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment',
      'post-incident-m365-tenant-hardening-checklist-after-account-takeover'
    ]
  },
  {
    slug: 'primary-refresh-token-prt-and-session-cookie-replay-indicators',
    title: 'Primary Refresh Token (PRT) & Session Cookie Replay Indicators in Entra Logs',
    description: 'Recognize stolen PRT and browser cookie replay attacks across deviceDetail, tokenIssuerType, sessionId, and cross-location Entra Sign-In events.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'PRT replay indicators Entra sign-in logs',
    mitreId: 'T1550.004',
    readTime: '7 min read',
    published: '2026-11-23',
    updated: '2026-12-05',
    directAnswer: 'When an adversary extracts a Windows Primary Refresh Token (PRT) or browser session cookie via infostealer malware or AiTM phishing, Entra Sign-In logs reveal the same sessionId or deviceId suddenly authenticating from a foreign residential/VPS IP, or a PRT-claimed session lacking matching managed device compliance.',
    intro: 'Infostealers like Lumma, RedLine, and browser-cookie dumpers routinely steal live Entra session artifacts straight off compromised laptops—allowing attackers to bypass passwords and MFA completely without sending a phishing link.',
    deepDive: 'Compare deviceDetail.deviceId, deviceDetail.isManaged, deviceDetail.isCompliant, and ipAddress across successive events sharing the same sessionId or userPrincipalName. If a corporate laptop’s deviceId suddenly resolves from a foreign hosting ASN—or a session switches OS/UserAgent mid-flight—treat it as token/cookie replay.',
    fieldTable: [
      ['sessionId', 'Shared across token exchanges', 'Same sessionId across 2 different ASNs/countries'],
      ['deviceDetail.deviceId', 'Entra registered/joined endpoint ID', 'Check if legitimate laptop IP matches sign-in IP'],
      ['tokenIssuerType', 'AzureAD vs. ADFS federated issuer', 'Anomalies indicate SAML or token replay'],
      ['authenticationProcessingDetails', 'Contains PRT / cookie usage flags', 'Verify "Is PRT Present" vs. external IP']
    ],
    jsonTitle: 'Token Replay Pattern Across Two ASNs',
    jsonSample: '{\n  "sessionId": "aa11bb22-33cc-44dd-55ee-667788990011",\n  "userPrincipalName": "dev.ops@contoso-demo.invalid",\n  "ipAddress": "185.220.101.45",\n  "deviceDetail": { "operatingSystem": "Windows 10", "isCompliant": false },\n  "location": { "city": "Amsterdam", "countryOrRegion": "NL" }\n}',
    commandTitle: 'Invalidate Stolen PRTs & Refresh Tokens Immediately',
    commandSample: 'Revoke-MgUserSignInSession -UserId "dev.ops@domain.com"\n# If endpoint infostealer compromised the Windows PRT, also disable/rotate device object:\nGet-MgUserRegisteredDevice -UserId "dev.ops@domain.com" | Format-Table Id, DisplayName, OperatingSystem',
    triageSteps: [
      'Check AuditVane rule AV-009 (Multi-Country / IP Hopping) and group events by sessionId.',
      'Verify on the employee’s physical endpoint (EDR) whether browser cookies or LSASS/CloudAP PRT artifacts were dumped.',
      'Run Revoke-MgUserSignInSession AND isolate/reimage the infected laptop if infostealer malware extracted a live PRT.'
    ],
    pitfalls: 'Revoking a user’s session stops cloud refresh tokens, but if an infostealer persists on the employee’s Windows PC, the attacker will immediately steal the newly issued PRT after the user signs back in.',
    faqs: [
      { q: 'Can Entra Token Protection stop stolen cookie/PRT replay?', a: 'Yes—Microsoft Entra Token Protection binds refresh tokens cryptographically to the TPM on compliant Windows devices so stolen tokens fail when replayed from another host.' },
      { q: 'How is PRT theft different from AiTM?', a: 'AiTM steals session cookies via a reverse proxy during login; PRT/cookie theft extracts tokens locally via endpoint malware or infostealers.' },
      { q: 'Does AuditVane show deviceDetail fields?', a: 'Yes! Click any Entra Sign-In row in AuditVane to inspect all flattened deviceDetail properties.' }
    ],
    relatedSlugs: [
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'decoding-sessionid-and-correlationid-across-purview-and-entra-logs',
      'impossible-travel-vs-vpn-false-positives-asn-and-ip-triage-in-entra'
    ]
  },
  {
    slug: 'device-code-phishing-detection-in-entra-id-sign-in-logs',
    title: 'Device Code Flow Phishing Detection in Microsoft Entra ID Sign-In Logs',
    description: 'Hunt OAuth Device Code Authentication phishing attacks in Entra Sign-In JSON exports via authenticationProtocol = deviceCode and cross-IP issuance.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'device code phishing Entra ID logs',
    mitreId: 'T1528 / T1566',
    readTime: '6 min read',
    published: '2026-11-24',
    updated: '2026-12-05',
    directAnswer: 'In Microsoft Entra ID Sign-In logs, Device Code Phishing surfaces through authenticationProtocol = "deviceCode", often tied to legitimate first-party client IDs like Microsoft Authentication Broker or Azure CLI, where the token polling IP (attacker VPS) differs completely from the victim IP that typed the 8-character code at microsoft.com/devicelogin.',
    intro: 'Device Code flow was built for smart TVs and headless IoT devices without browsers—yet red teams and threat groups (such as Storm-2372) abuse it heavily in Teams and email phishing lures because the user enters the code directly on the official microsoft.com/devicelogin domain, bypassing domain reputation checks.',
    deepDive: 'When analyzing Entra Sign-In JSON in AuditVane, inspect authenticationProtocol and clientAppUsed alongside multi-IP correlation (AV-009). Even better, organizations that don’t need IoT device logins should explicitly block Device Code flow via Conditional Access Authentication Flows policies.',
    fieldTable: [
      ['authenticationProtocol = deviceCode', 'Explicit Entra sign-in marker for device code', 'Rare outside headless CLI/IoT setups'],
      ['Resource = Microsoft Graph / Teams', 'High-privilege scopes requested', 'Allows instant mail, Teams & SharePoint access'],
      ['Attacker IP != Victim IP', 'Attacker polls token from VPS', 'Check AV-009 IP divergence'],
      ['App = Microsoft Office / Azure CLI', 'First-party client IDs spoofed', 'Bypasses third-party app consent restrictions']
    ],
    jsonTitle: 'Entra Device Code Flow Sign-In Sample',
    jsonSample: '{\n  "userPrincipalName": "engineer@contoso-demo.invalid",\n  "appDisplayName": "Microsoft Authentication Broker",\n  "authenticationProtocol": "deviceCode",\n  "ipAddress": "185.220.101.45",\n  "conditionalAccessStatus": "success",\n  "status": { "errorCode": 0 }\n}',
    commandTitle: 'Hunt Device Code Sign-Ins in Microsoft Sentinel / Graph',
    commandSample: 'SigninLogs\n| where AuthenticationProtocol == "deviceCode"\n| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, ResourceDisplayName, Location, UserAgent',
    triageSteps: [
      'Search loaded Entra JSON exports in AuditVane for "deviceCode" across the flattened Inspector fields.',
      'Check every IP and AppDisplayName associated with deviceCode authorizations.',
      'Revoke user sessions immediately and implement a Conditional Access policy blocking the Device Code authentication flow.'
    ],
    pitfalls: 'Because Device Code phishing uses Microsoft’s own first-party Client IDs (e.g., Microsoft Office or Azure CLI), restricting third-party user OAuth consent does NOT stop Device Code phishing—only blocking Authentication Flow: Device code transfer in Conditional Access does.',
    faqs: [
      { q: 'Does standard MFA block Device Code Phishing?', a: 'No! The victim happily completes their own MFA challenge at microsoft.com/devicelogin, handing the resulting OAuth token directly to the attacker polling in the background.' },
      { q: 'Can you block Device Code flow in Microsoft Entra ID?', a: 'Yes—Conditional Access supports a dedicated "Authentication flows" condition targeting "Device code flow" with Block Access.' },
      { q: 'How do I spot it in AuditVane?', a: 'Type deviceCode in AuditVane’s Search box and inspect AV-009 multi-IP correlation alerts.' }
    ],
    relatedSlugs: [
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'investigating-illicit-oauth-consent-grants-in-m365-and-entra-logs',
      'conditional-access-status-failure-success-notapplied-forensic-guide'
    ]
  },
  {
    slug: 'conditional-access-status-failure-success-notapplied-forensic-guide',
    title: 'Conditional Access Status Explained: Success, Failure & NotApplied in Forensics',
    description: 'Interpret conditionalAccessStatus and appliedConditionalAccessPolicies in Entra ID Sign-In logs to catch policy gaps and bypasses during breaches.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'conditionalAccessStatus notApplied failure Entra',
    mitreId: 'T1556 / T1078',
    readTime: '6 min read',
    published: '2026-11-25',
    updated: '2026-12-05',
    directAnswer: 'In Entra Sign-In logs, conditionalAccessStatus = "failure" means at least one Grant control blocked the sign-in, "success" means all enforced policies were satisfied, and "notApplied" means NO Conditional Access policy targeted that user, app, or client protocol—often exposing an unguarded gap exploited by attackers.',
    intro: 'Seeing conditionalAccessStatus = notApplied on an external login to Microsoft Graph or Exchange Online is a massive red flag: it means the sign-in slipped past every single Conditional Access rule in your tenant, usually via an excluded user group, excluded app, or legacy protocol.',
    deepDive: 'Expand appliedConditionalAccessPolicies inside AuditVane’s Flattened Event Inspector to see every individual policy’s displayName, enforcedGrantControls, and result (success, failure, notEnabled, reportOnly, notApplied). Report-Only failures highlight attacker logins that would have been blocked if the policy were enforced.',
    fieldTable: [
      ['success', 'All applicable CA policies passed', 'Verify which grant control passed (MFA vs Compliant)'],
      ['failure', 'Blocked by active CA policy', 'Triggers AuditVane AV-006; check attacker IP & password status'],
      ['notApplied', 'Zero policies matched this login flow', 'Audit exclusions, legacy apps, or service accounts'],
      ['reportOnlyFailure', 'Policy in Report-Only would have blocked', 'High-value signal to promote policy to On']
    ],
    jsonTitle: 'Applied Conditional Access Policy Breakdown',
    jsonSample: '{\n  "conditionalAccessStatus": "notApplied",\n  "clientAppUsed": "IMAP4",\n  "appliedConditionalAccessPolicies": [\n    { "displayName": "Require MFA All Users", "result": "notApplied", "conditionsNotSatisfied": "clientApps" }\n  ]\n}',
    commandTitle: 'Find Logins Where Conditional Access Was Not Applied',
    commandSample: 'SigninLogs\n| where ConditionalAccessStatus == "notApplied" and ResultType == 0\n| summarize Hits=count() by UserPrincipalName, AppDisplayName, ClientAppUsed, IPAddress',
    triageSteps: [
      'Inspect AV-006 alerts and filter AuditVane for notApplied or failure conditionalAccessStatus entries.',
      'Check conditionsNotSatisfied in appliedConditionalAccessPolicies to identify why a policy skipped the event.',
      'Eliminate unnecessary user/app exclusions and close legacy clientAppUsed bypasses.'
    ],
    pitfalls: 'Security Defaults tenants always report conditionalAccessStatus = notApplied because Security Defaults operates outside the Conditional Access engine—verify whether Security Defaults or CA is active first.',
    faqs: [
      { q: 'Why does conditionalAccessStatus show notApplied on a tenant using CA?', a: 'Common causes include user exclusion groups, excluded cloud apps, legacy clientAppUsed gaps, or system/resource sign-ins not targeted by All Cloud Apps.' },
      { q: 'Should I investigate failed CA sign-ins?', a: 'Yes! A failure (53003) from a foreign IP often proves the attacker already obtained valid credentials or an active token before CA stopped them.' },
      { q: 'Does AuditVane flatten appliedConditionalAccessPolicies?', a: 'Yes, AuditVane unpacks policy names and results inside the Flattened Event Inspector.' }
    ],
    relatedSlugs: [
      'entra-id-sign-in-error-codes-50126-50074-50076-53003-cheat-sheet',
      'legacy-exchange-protocols-imap-pop3-smtp-auth-audit-log-hunting',
      'break-glass-emergency-account-monitoring-in-entra-sign-in-logs'
    ]
  },
  {
    slug: 'entra-id-identity-protection-risk-levels-and-risk-detections-explained',
    title: 'Entra ID Identity Protection Risk Levels & Risk Detections in Sign-In Logs',
    description: 'Understand riskLevelDuringSignIn, riskLevelAggregated, and riskEventTypes_v2 in Entra Sign-In JSON exports to prioritize real account takeovers.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'riskLevelDuringSignIn riskEventTypes_v2 Entra',
    mitreId: 'T1078 / Identity Risk',
    readTime: '6 min read',
    published: '2026-11-26',
    updated: '2026-12-05',
    directAnswer: 'Microsoft Entra Sign-In logs store automated threat intelligence flags inside riskLevelDuringSignIn, riskLevelAggregated, and riskEventTypes_v2—capturing anonymousIPAddress, unfamiliarFeatures, impossibleTravel, and anonymizedTokenIssuer detections. AuditVane rule AV-006 automatically elevates medium and high risk sign-ins for immediate review.',
    intro: 'Even before you run external threat-intel lookups on IP addresses, Microsoft Entra ID embeds its own risk engine verdicts directly inside exported Sign-In JSON records—giving P2 (and partial P1/Standard) tenants high-signal alerts baked right into the raw log.',
    deepDive: 'Note the distinction between riskLevelDuringSignIn (real-time score evaluated at the moment of login) and riskLevelAggregated (which can escalate later to high once Microsoft’s offline models detect leaked credentials or token replay anomalies hours after the session started).',
    fieldTable: [
      ['anonymousIPAddress', 'Tor, anonymous VPN, or residential proxy', 'High risk in AiTM & BEC logins'],
      ['unfamiliarFeatures', 'Unusual IP + device + ASN combination', 'Classic post-phish session anomaly'],
      ['mcasImpossibleTravel', 'Defender for Cloud Apps geo-velocity flag', 'Check ASN before dismissing as VPN'],
      ['tokenIssuerAnomaly / AiTM', 'Suspicious token characteristics', 'Treat as critical account takeover']
    ],
    jsonTitle: 'Entra Risk Detections Inside Sign-In JSON',
    jsonSample: '{\n  "riskLevelDuringSignIn": "high",\n  "riskLevelAggregated": "high",\n  "riskState": "atRisk",\n  "riskEventTypes_v2": ["anonymizedIPAddress", "unfamiliarFeatures"]\n}',
    commandTitle: 'Query Risky Users & Detections via Microsoft Graph',
    commandSample: 'Get-MgRiskDetection -Filter "riskLevel eq \'high\'" -Top 100 | Format-Table ActivityDateTime, UserPrincipalName, RiskEventType, IpAddress, DetectionTimingType',
    triageSteps: [
      'Filter Entra JSON in AuditVane by AV-006 to isolate every medium/high risk sign-in.',
      'Check riskEventTypes_v2 in the Event Inspector to see whether anonymizedIPAddress or unfamiliarFeatures triggered.',
      'Confirm risky user state in Entra Protection and dismiss only after verified out-of-band confirmation.'
    ],
    pitfalls: 'Tenants with Entra ID P1 only receive limited risk detections without automated risk-based Conditional Access remediation—meaning high-risk logins may still show status.errorCode 0 (Success) unless manually blocked.',
    faqs: [
      { q: 'Why does riskLevelAggregated differ from riskLevelDuringSignIn?', a: 'Offline risk signals (such as delayed AiTM correlation or leaked credential feeds) update riskLevelAggregated after the initial real-time login completed.' },
      { q: 'What does riskState = confirmedCompromised mean?', a: 'Either an admin or Identity Protection automation explicitly flagged the identity as breached—requiring full password + token revocation.' },
      { q: 'Does AuditVane flag riskLevelDuringSignIn automatically?', a: 'Yes, rule AV-006 flags both medium and high riskLevelDuringSignIn and riskLevelAggregated entries.' }
    ],
    relatedSlugs: [
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'impossible-travel-vs-vpn-false-positives-asn-and-ip-triage-in-entra',
      'complete-bec-incident-response-playbook-from-first-alert-to-containment'
    ]
  },
  {
    slug: 'impossible-travel-vs-vpn-false-positives-asn-and-ip-triage-in-entra',
    title: 'Impossible Travel vs. VPN False Positives: ASN & IP Triage in Entra Sign-In Logs',
    description: 'Distinguish genuine multi-country BEC/AiTM account takeovers from corporate VPNs, iCloud Private Relay, and mobile carrier hopping in Entra logs.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'impossible travel false positive ASN Entra ID',
    mitreId: 'T1078',
    readTime: '6 min read',
    published: '2026-11-27',
    updated: '2026-12-05',
    directAnswer: 'True Impossible Travel compromises switch not only geography, but also Autonomous System Number (ASN), browser UserAgent, and session purpose—jumping from a residential ISP in Windows Edge to a VPS hosting provider running axios or OWA MailItemsAccessed. Corporate VPNs and iCloud Private Relay stay consistent across known ASNs and client devices.',
    intro: 'Impossible travel alerts are notorious for alert fatigue: mobile roaming, split-tunnel VPNs, and Apple Private Relay trigger location shifts daily. Knowing how to separate noisy false positives from real multi-country AiTM compromises saves hours of wasted escalations.',
    deepDive: 'AuditVane rule AV-009 automatically highlights any account appearing across 2+ countries or 3+ external IPs inside your loaded log window, letting you immediately compare each IP’s UserAgent, ClientApp, and downstream Exchange/SharePoint activity side-by-side.',
    fieldTable: [
      ['Corporate SASE / Zscaler / Palo Alto', 'Known enterprise egress ASN', 'Consistent deviceId & compliant OS'],
      ['iCloud Private Relay / Mobile Carrier', 'Apple/Telecom ASN, Safari/iOS UA', 'Consistent mobile deviceDetail'],
      ['VPS / Hosting ASN (DO, OVH, M247)', 'Datacenter IP accessing OWA/Graph', 'High likelihood of AiTM/BEC proxy'],
      ['Residential Proxy + Scripted UA', 'Consumer ISP in foreign country + axios', 'Classic modern Tycoon/Evilginx replay']
    ],
    jsonTitle: 'Multi-Country ASN Shift in Entra Sign-In Telemetry',
    jsonSample: '{\n  "userPrincipalName": "exec@contoso-demo.invalid",\n  "ipAddress": "185.220.101.45",\n  "autonomousSystemNumber": 205100,\n  "location": { "city": "Amsterdam", "countryOrRegion": "NL" },\n  "deviceDetail": { "browser": "Edge 131", "isCompliant": false }\n}',
    commandTitle: 'List Distinct IPs, Countries & User-Agents per User',
    commandSample: 'SigninLogs\n| summarize IPs=make_set(IPAddress), Countries=make_set(LocationDetails.countryOrRegion), UAs=make_set(UserAgent) by UserPrincipalName\n| where array_length(Countries) > 1',
    triageSteps: [
      'Review AV-009 multi-country / multi-IP detections in AuditVane.',
      'Check whether the new IP correlates with different UserAgents, non-compliant devices, or immediate Inbox Rule / MFA changes.',
      'Verify unknown IPs against your corporate VPN egress list and ASN ownership before confirming benign travel.'
    ],
    pitfalls: 'Do not dismiss an impossible travel alert simply because the attacker’s IP geolocates to the same city as your employee—many modern BEC kits deliberately rent residential proxies inside the victim’s target metro area.',
    faqs: [
      { q: 'Why do attackers use local residential proxies?', a: 'To evade country-based Conditional Access blocks and blend in with domestic city geolocation.' },
      { q: 'How does AuditVane detect multi-IP hopping?', a: 'Rule AV-009 dynamically aggregates distinct non-private IPs and country codes per actor across all merged CSV and JSON logs.' },
      { q: 'What tells me a same-country IP is still malicious?', a: 'Mismatched UserAgent, unmanaged deviceDetail, unfamiliar ASN, or immediate MailItemsAccessed/New-InboxRule bursts.' }
    ],
    relatedSlugs: [
      'how-to-detect-aitm-evilginx-phishing-in-entra-id-sign-in-logs',
      'spotting-suspicious-user-agents-python-axios-curl-in-entra-logs',
      'primary-refresh-token-prt-and-session-cookie-replay-indicators'
    ]
  }
];

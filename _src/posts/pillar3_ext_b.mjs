export const PILLAR_3_EXT_B = [
  {
    slug: 'aadsts500011-resource-principal-not-found',
    layoutVariant: 'playbook',
    seoTitle: 'AADSTS500011 Resource Principal Guide',
    title: 'AADSTS500011 Forensics: Resource Principal Not Found Errors in Entra Logs',
    description: 'Diagnose AADSTS500011 resource principal not found logs in Entra ID to spot disabled SaaS targets, misconfigured APIs, and cross-tenant probing.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS500011 resource principal',
    mitreId: 'T1528',
    relatedRules: ['AV-005', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-06',
    updated: '2026-12-09',
    directAnswer: 'AADSTS500011 (InvalidResource) means the requested target resource principal or API URI does not exist or is not provisioned as a service principal inside the target Entra ID tenant. In DFIR, investigate external AADSTS500011 spikes targeting unfamiliar GUIDs to detect multi-tenant OAuth reconnaissance, unauthorized API probing, or leftover app references after removing a malicious service principal.',
    intro: [
      'When an application or script requests an OAuth token for a specific API audience, Microsoft Entra ID verifies that a corresponding service principal exists inside the destination tenant. If the resource identifier is misspelled, unconsented, deprovisioned, or sent to the wrong tenant ID, Entra terminates the request with status.errorCode 500011.',
      'Unlike AADSTS50011—which flags a mismatched redirect URI on a known app—AADSTS500011 specifically involves a missing target resource principal. For security teams, unexpected 500011 events frequently appear right after deleting a rogue enterprise application or while an attacker scans tenant endpoints for installed SaaS integrations.'
    ],
    deepDive: [
      'During post-incident cleanup of an illicit OAuth grant, removing the service principal stops the attacker from exchanging tokens for that custom resource—and any subsequent polling hits AADSTS500011. Checking resourceId and appId together tells defenders whether a broken developer CI pipeline caused the error or an external client kept chasing a purged target.',
      'Also watch for attackers authenticating to a single-tenant endpoint while requesting first-party APIs disabled in your tenant (such as legacy Azure AD Graph or disabled Intune/Purview portals) as they map what licenses and workloads exist.'
    ],
    scenario: 'One day after IR deletes a suspicious third-party sync app from Enterprise Applications, non-interactive logs record nine AADSTS500011 hits from 198.51.100.64 targeting api://00000000-0000-4000-8000-500011000021. Loading the export into AuditVane surfaces AV-005 context and AV-006 failures, confirming the attacker’s external daemon lost access to the removed service principal and exposing the client IP for firewall blocking.',
    fieldTable: [
      ['status.errorCode = 500011', 'Target resource principal missing in tenant', 'Confirms API/service principal absent or deleted'],
      ['resourceDisplayName / resourceId', 'Requested audience URI or GUID', 'Unfamiliar GUIDs flag rogue API probing'],
      ['appDisplayName / appId', 'Client app attempting token request', 'Links failure to specific caller identity'],
      ['ipAddress / ASN', 'Origin requesting missing resource', 'External VPS IP distinguishes attackers from dev builds'],
      ['homeTenantId vs resourceTenantId', 'Cross-tenant routing boundary', 'Detects tokens pointed at wrong customer tenant'],
      ['isInteractive', 'Interactive vs background call', 'Non-interactive loops indicate orphaned/attacker daemons']
    ],
    comparisonTitle: 'AADSTS500011 vs. Related App & Resource Error Codes',
    comparisonHeaders: ['Error Code', 'Missing / Mismatched Component', 'Primary Investigation Step'],
    comparisonRows: [
      ['500011', 'Target resource / API service principal', 'Check if deleted or missing in Enterprise Apps'],
      ['50011', 'OAuth redirect_uri / reply URL', 'Check for spoofed callback domains or dev typos'],
      ['700016', 'Client application ID (calling app)', 'Confirm caller appId exists in directory'],
      ['65001', 'Missing user or admin consent grant', 'Audit consent requests and permission scope']
    ],
    jsonTitle: 'Entra ID AADSTS500011 Resource Principal Not Found JSON',
    jsonSample: '{\n  "id": "signin-500011-a21",\n  "createdDateTime": "2026-12-06T14:22:18Z",\n  "userPrincipalName": "svc.sync@contoso-demo.invalid",\n  "appDisplayName": "Unknown External Daemon",\n  "resourceDisplayName": "api://00000000-0000-4000-8000-500011000021",\n  "ipAddress": "198.51.100.64",\n  "isInteractive": false,\n  "conditionalAccessStatus": "notApplied",\n  "status": {\n    "errorCode": 500011,\n    "failureReason": "The resource principal named api://00000000-0000-4000-8000-500011000021 was not found in the tenant named Contoso Demo."\n  }\n}',
    jsonWalkthrough: [
      'Notice failureReason names both the missing resource URI and tenant: this error cleanly verifies the deleted service principal can no longer receive newly minted access tokens.'
    ],
    commandTitle: 'KQL Hunt for Repeated AADSTS500011 Resource Probing',
    commandSample: '// Group missing-resource probes by caller app, target resource, and IP\nunion SigninLogs, AADNonInteractiveUserSignInLogs\n| where TimeGenerated > ago(14d) and ResultType == "500011"\n| summarize Hits=count(), DistinctIPs=dcount(IPAddress), IPs=make_set(IPAddress, 5) by AppDisplayName, ResourceDisplayName, UserPrincipalName\n| order by Hits desc',
    commandOutputTitle: 'Sample KQL Missing-Resource Table',
    commandOutputSample: 'AppDisplayName          ResourceDisplayName                       UserPrincipalName             Hits DistinctIPs\n--------------          -------------------                       -----------------             ---- -----------\nUnknown External Daemon api://00000000-0000-4000-8000-500011000021 svc.sync@contoso-demo.invalid 9    1',
    triageSteps: [
      'Load interactive and non-interactive Sign-In JSON exports into AuditVane and filter errorCode 500011.',
      'Check Directory AuditLogs for recent Delete service principal or Remove OAuth2PermissionGrant actions matching the resource GUID.',
      'If unexpected, pivot on the caller IP and appId to determine if an external script probed multiple tenants.',
      'Do not blindly recreate missing Enterprise Apps simply to silence 500011 errors before confirming business ownership.'
    ],
    verificationChecklist: [
      'Confirmed deleted rogue service principals remain absent across the tenant.',
      'Verified developer staging scripts did not target production tenant IDs by mistake.',
      'Reviewed caller IP reputation across active errorCode 0 sign-ins.'
    ],
    pitfalls: [
      'Do not confuse 500011 (six digits: resource principal not found) with 50011 (five digits: redirect URI mismatch)—they point to completely different objects inside Entra ID.',
      'Multi-tenant SaaS migrations routinely emit 500011 during cutover while service principals propagate across clouds.'
    ],
    faqs: [
      { q: 'What is the difference between AADSTS500011 and AADSTS50011?', a: '500011 means the target resource/API service principal was not found in the tenant; 50011 means the reply URL (redirect_uri) in the OAuth request did not match app registration settings.' },
      { q: 'Why do I see AADSTS500011 after deleting an illicit OAuth app?', a: 'Any surviving script or token poller still requesting tokens for that removed service principal receives 500011, proving containment blocked token issuance.' },
      { q: 'Can developers cause AADSTS500011 accidentally?', a: 'Yes—typos in Application ID URIs, omitting the /.default suffix incorrectly, or authenticating to the wrong tenant ID commonly trigger 500011.' }
    ],
    relatedSlugs: [
      'aadsts700016-application-not-found-entra-logs',
      'aadsts50011-redirect-uri-mismatch-oauth-logs',
      'aadsts65001-oauth-consent-missing-entra-logs'
    ]
  },
  {
    slug: 'aadsts50011-redirect-uri-mismatch-oauth-logs',
    layoutVariant: 'reference',
    seoTitle: 'AADSTS50011 Redirect URI Mismatch Guide',
    title: 'AADSTS50011 Reference: OAuth Redirect URI Mismatch Hunting in Entra ID Logs',
    description: 'Analyze AADSTS50011 redirect URI mismatch logs in Entra ID to spot illicit OAuth phishing callbacks, open-redirect abuse, and broken SSO apps.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50011 redirect URI mismatch',
    mitreId: 'T1528',
    relatedRules: ['AV-005', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-06',
    updated: '2026-12-09',
    directAnswer: 'AADSTS50011 (InvalidRedirectUri) occurs when the redirect_uri parameter in an OAuth 2.0 or OpenID Connect request does not exactly match a reply URL registered on the Entra ID application. In threat hunting, unexpected 50011 errors can expose attackers attempting authorization-code interception or misconfigured illicit consent phishing lures redirecting victims toward attacker-controlled domains.',
    intro: [
      'Microsoft Entra ID validates OAuth redirect URIs strictly—checking scheme (https vs http), hostname, path casing, and port—before returning an authorization code or token. Whenever a caller supplies a reply URL missing from the app registration manifest, Entra halts the handshake with status.errorCode 50011.',
      'While web developers routinely trigger 50011 during staging deployments, security teams treat unrecognized 50011 spikes on production enterprise applications as potential authorization-code theft attempts or sloppy phishing campaigns testing legitimate client IDs with rogue callback URLs.'
    ],
    deepDive: [
      'During illicit OAuth phishing or redirect-abuse probing, attackers often craft login links reusing a well-known first-party or corporate appId while swapping redirect_uri to an external capture domain. Entra’s strict reply-URL check rejects those probes with 50011—leaving a clean trail inside Sign-In logs naming both the targeted appId and the offending request origin.',
      'Never respond to a sudden 50011 ticket by blindly adding an unfamiliar URL or wildcard domain to an app registration’s Redirect URIs list; doing so turns Entra itself into a token-stealing open redirect.'
    ],
    scenario: 'A helpdesk queue flags five AADSTS50011 errors against the corporate VPN SSO app from 192.0.2.83 targeting three executives (including cfo@contoso-demo.invalid). Reviewing status.additionalDetails in AuditVane shows an unauthorized external callback URL was submitted in the OAuth query—never registered on the app. IR flags an attempted OAuth token-interception lure and keeps the reply-URL allowlist strictly locked.',
    fieldTable: [
      ['status.errorCode = 50011', 'Redirect URI mismatched app registration', 'Check if spoofed external callback was requested'],
      ['status.additionalDetails', 'Prints or summarizes rejected URL mismatch', 'Reveals suspicious external callback domain'],
      ['appDisplayName / appId', 'Targeted OAuth client application', 'High-value SSO/first-party apps attract probing'],
      ['ipAddress / ASN', 'Caller triggering mismatched OAuth flow', 'External VPN/VPS signals probing vs developer laptop'],
      ['userAgent', 'Browser or test script sending auth link', 'Automated scanners probe multiple redirect paths'],
      ['riskLevelDuringSignIn', 'Identity Protection session verdict', 'Escalates priority when paired with suspicious URL']
    ],
    comparisonTitle: 'Developer Misconfiguration vs. OAuth Redirect Probing (AADSTS50011)',
    comparisonHeaders: ['Dimension', 'Internal Dev / SSO Migration', 'OAuth Callback Abuse Attempt'],
    comparisonRows: [
      ['Callback Domain', 'localhost, dev subdomain, trailing slash typo', 'Unrelated external domain or lookalike host'],
      ['Target Users', 'Single engineer testing new deployment', 'Executives or random employees clicking phishing link'],
      ['Request Origin', 'Corporate VPN / developer office IP', 'External hosting VPS or distributed victim clicks'],
      ['Fix Action', 'Register exact verified HTTPS endpoint', 'Block domain; never add attacker URI or wildcard']
    ],
    jsonTitle: 'Entra ID AADSTS50011 Redirect URI Mismatch JSON',
    jsonSample: '{\n  "id": "signin-50011-b22",\n  "createdDateTime": "2026-12-06T16:40:12Z",\n  "userPrincipalName": "cfo@contoso-demo.invalid",\n  "appDisplayName": "Corporate VPN SSO",\n  "ipAddress": "192.0.2.83",\n  "clientAppUsed": "Browser",\n  "conditionalAccessStatus": "notApplied",\n  "status": {\n    "errorCode": 50011,\n    "failureReason": "The reply URL specified in the request does not match the reply URLs configured for the application.",\n    "additionalDetails": "The redirect URI supplied in the authorize request did not match any registered callback for this appId."\n  }\n}',
    jsonWalkthrough: [
      'A non-developer executive hitting 50011 on Corporate VPN SSO signals a crafted external link—confirm how the executive received the URL before making any app-registration change.'
    ],
    commandTitle: 'KQL Query for Suspicious AADSTS50011 Events on Production Apps',
    commandSample: '// Spot 50011 mismatches targeting multiple users or high-value SSO applications\nSigninLogs\n| where TimeGenerated > ago(14d) and ResultType == "50011"\n| summarize Hits=count(), Users=dcount(UserPrincipalName), IPs=make_set(IPAddress, 6) by AppDisplayName, AppId\n| where Users >= 2 or Hits >= 5\n| order by Users desc, Hits desc',
    commandOutputTitle: 'Sample KQL Multi-User 50011 Alert',
    commandOutputSample: 'AppDisplayName      AppId                                Hits Users IPs\n--------------      -----                                ---- ----- ---\nCorporate VPN SSO   22222222-3333-4444-5555-666666666666 5    3     ["192.0.2.83","203.0.113.40"]',
    triageSteps: [
      'Load Sign-In JSON exports into AuditVane and group 50011 hits by appDisplayName and user count.',
      'Obtain the exact phishing email or URL clicked if multiple non-technical users hit the same 50011 error.',
      'Check Directory AuditLogs for any Update application events adding unauthorized reply URLs or wildcards.',
      'Keep redirect URIs strictly exact (HTTPS, no wildcards) and educate admins never to whitelist unknown URLs.'
    ],
    verificationChecklist: [
      'Verified no unauthorized redirect URI was added to the app registration manifest.',
      'Checked email logs for inbound phishing lures carrying malformed OAuth links.',
      'Confirmed zero successful code exchanges occurred from flagged external IPs.'
    ],
    pitfalls: [
      'HTTP vs HTTPS mismatches or missing trailing slashes trigger benign 50011 failures constantly during migrations—verify the exact failing appId and user role.',
      'Adding wildcard reply URIs to fix 50011 errors drastically weakens OAuth security and opens authorization-code hijack paths.'
    ],
    faqs: [
      { q: 'Can an attacker steal tokens simply by causing AADSTS50011?', a: 'No—50011 proves Entra rejected the unregistered callback URL before sending an authorization code. However, it exposes probing or phishing activity targeting your appId.' },
      { q: 'Why do attackers abuse real appIds in redirect URI tests?', a: 'Using a trusted Microsoft or corporate appId makes phishing consent screens look familiar—so testing unregistered redirect URLs helps them check for loose wildcard rules.' },
      { q: 'How should AuditLogs be checked after a 50011 spike?', a: 'Search Directory Audits for Update application mutations touching replyUrlsWithType to ensure no insider or compromised admin registered an external callback.' }
    ],
    relatedSlugs: [
      'aadsts500011-resource-principal-not-found',
      'aadsts65004-user-declined-oauth-consent-logs',
      'aadsts9002313-malformed-oauth-request-entra'
    ]
  },
  {
    slug: 'aadsts500121-mfa-failed-declined-fatigue-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'AADSTS500121 MFA Declined & Fatigue Guide',
    title: 'AADSTS500121 Walkthrough: Detecting MFA Denials & Push Fatigue in Entra Logs',
    description: 'Analyze AADSTS500121 MFA failed or declined sign-in logs in Microsoft Entra ID to catch push-bombing attacks, compromised passwords, and victim rejections.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS500121 MFA declined',
    mitreId: 'T1621',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-07',
    updated: '2026-12-10',
    directAnswer: 'AADSTS500121 (AuthenticationFailed) indicates the user failed, timed out, or explicitly denied a Multi-Factor Authentication prompt during sign-in. Crucially, reaching the MFA prompt confirms the submitted password was VALID—making bursts of AADSTS500121 from unfamiliar IPs high-confidence evidence of MFA fatigue (push bombing) requiring immediate password reset and session triage.',
    intro: [
      'When an employee wakes up to unexpected Authenticator prompts and taps "No, it’s not me" or lets the push expire, Microsoft Entra ID writes status.errorCode 500121 into interactive Sign-In logs. Inside status.additionalDetails, Entra records whether the user actively denied the request, ignored it, or tripped fraud alerts.',
      'For SOC analysts, AADSTS500121 is never a "harmless failed login." Because Entra already verified the employee’s password before dispatching that push notification, even a single declined MFA challenge from an external IP signals an active adversary holding valid credentials.'
    ],
    deepDive: [
      'MFA fatigue attacks rely on repetition: spamming 10 to 30 login requests in minutes until an exhausted worker taps Approve. Look closely at bursts of 500121 events spaced 30 to 90 seconds apart—and ALWAYS scan the trailing 10 minutes for an errorCode 0 from the same IP or ASN, proving the attacker wore the victim down.',
      'Migrating away from plain push approvals to Number Matching (enabled by default in Microsoft Authenticator) plus Additional Context (showing app name and geographic location) and FIDO2 passkeys sharply reduces push-bombing success.'
    ],
    scenario: 'At 06:48 UTC, an IT helpdesk engineer (desk.eng@contoso-demo.invalid) emits 12 AADSTS500121 events in nine minutes from 203.0.113.175 with status.additionalDetails reading "MFA denied; user declined the authentication." On the 13th attempt at 06:58 UTC, errorCode 0 fires. Importing the JSON into AuditVane illuminates AV-006 and AV-009, exposing the classic fatigue-to-takeover sequence and prompting instant containment.',
    fieldTable: [
      ['status.errorCode = 500121', 'MFA challenge failed, declined, or timed out', 'Valid password proved; check for fatigue burst'],
      ['status.additionalDetails', 'Denied vs timeout vs fraud alert text', 'Explicit "user declined" demands urgent IR'],
      ['authenticationDetails[]', 'Password + MFA step outcomes', 'Confirms exact MFA method (Push, SMS, TOTP)'],
      ['ipAddress / ASN', 'Network triggering MFA prompts', 'Foreign VPS/proxy confirms attacker origin'],
      ['correlationId', 'Groups prompt retry chains', 'Check trailing errorCode 0 for takeover'],
      ['riskLevelDuringSignIn', 'Identity Protection score', 'Elevated risk reinforces credential theft']
    ],
    comparisonTitle: 'Reading status.additionalDetails Inside AADSTS500121 Events',
    comparisonHeaders: ['Detail Text Pattern', 'What Happened', 'SOC Urgency'],
    comparisonRows: [
      ['User declined / denied authentication', 'Employee actively rejected push notification', 'Critical — rotate password immediately'],
      ['MFA denied; user did not respond', 'Prompt timed out (push fatigue or distraction)', 'High — verify IP and contact employee'],
      ['Phone call went to voicemail / failed', 'Voice MFA fallback hit timeout or spam block', 'High — check for repeated retries + SIM swap'],
      ['Incorrect verification code entered', 'Wrong 6-digit TOTP typed (typo or replay)', 'Medium-High — inspect IP and retry count']
    ],
    jsonTitle: 'Entra ID AADSTS500121 Declined MFA Push JSON Event',
    jsonSample: '{\n  "id": "signin-500121-c23",\n  "createdDateTime": "2026-12-07T06:55:19Z",\n  "userPrincipalName": "desk.eng@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "203.0.113.175",\n  "clientAppUsed": "Browser",\n  "conditionalAccessStatus": "failure",\n  "riskLevelDuringSignIn": "high",\n  "authenticationDetails": [\n    { "authenticationMethod": "Password", "succeeded": true, "authenticationStepResultDetail": "Correct password" },\n    { "authenticationMethod": "Mobile app notification", "succeeded": false, "authenticationStepResultDetail": "MFA denied; user declined the authentication." }\n  ],\n  "status": {\n    "errorCode": 500121,\n    "failureReason": "Authentication failed during strong authentication request.",\n    "additionalDetails": "MFA denied; user declined the authentication."\n  }\n}',
    jsonWalkthrough: [
      'A password succeeded true step followed directly by "MFA denied; user declined the authentication" is textbook proof of an active push-bombing attempt against a compromised password.'
    ],
    commandTitle: 'KQL Hunt for MFA Fatigue Bursts & Succeeding errorCode 0 Events',
    commandSample: '// Catch 3+ MFA denials/timeouts in 15m and flag any errorCode 0 success right after\nSigninLogs\n| where TimeGenerated > ago(7d) and ResultType in ("500121", "0")\n| summarize Denied=countif(ResultType=="500121"), Succeeded=countif(ResultType=="0"), Details=make_set_if(Status.additionalDetails, ResultType=="500121", 3) by UserPrincipalName, IPAddress, bin(TimeGenerated, 15m)\n| where Denied >= 3\n| order by Succeeded desc, Denied desc',
    commandOutputTitle: 'Sample KQL MFA Fatigue Alert Table',
    commandOutputSample: 'TimeGenerated        UserPrincipalName             IPAddress       Denied Succeeded Details\n-------------        -----------------             ---------       ------ --------- -------\n2026-12-07T06:45:00Z desk.eng@contoso-demo.invalid 203.0.113.175   12     1         ["MFA denied; user declined..."]',
    triageSteps: [
      'Drop Entra Sign-In JSON exports into AuditVane and review AV-006 events for 500121 bursts.',
      'Check status.additionalDetails for explicit "user declined" or "fraud" messages.',
      'Search the next 30 minutes for any errorCode 0 login from the same IP or ASN indicating eventual approval.',
      'Reset the user’s password immediately, revoke sessions, and upgrade privileged users to FIDO2 passkeys.'
    ],
    verificationChecklist: [
      'Confirmed user password rotated after every external 500121 denial.',
      'Verified zero unauthorized MFA methods (AV-004) or inbox rules (AV-001) appeared after any trailing 0.',
      'Confirmed Authenticator Number Matching and geographic context prompts are enabled.'
    ],
    pitfalls: [
      'Employees accidentally hitting Deny or leaving phones on silent trigger isolated 500121 errors; corroborate IP, ASN, and retry count before waking on-call staff—yet never ignore explicit "user declined" from foreign IPs.',
      'Some third-party MFA apps routed through external auth methods report slightly different additionalDetails strings.'
    ],
    faqs: [
      { q: 'Does AADSTS500121 prove the attacker knows the password?', a: 'Yes—Entra sends MFA challenges only after primary password validation passes, so unrecognized 500121 events confirm password compromise.' },
      { q: 'How many 500121 events indicate MFA push bombing?', a: 'Even one external denial warrants password reset, while 3 or more prompts within 15 minutes strongly signals deliberate push-fatigue harassment.' },
      { q: 'Does Authenticator Number Matching completely eliminate fatigue attacks?', a: 'It drastically cuts accidental approvals, though social-engineering callers can still trick victims into typing a number; FIDO2 passkeys remain the strongest defense.' }
    ],
    relatedSlugs: [
      'mfa-fatigue-push-bombing-entra-log-hunting',
      'aadsts50074-strong-auth-mfa-required-triage',
      'aadsts50076-mfa-challenge-risk-policy-triage'
    ]
  },
  {
    slug: 'aadsts50020-external-guest-tenant-error-logs',
    layoutVariant: 'hunting',
    seoTitle: 'AADSTS50020 Guest Tenant Error Guide',
    title: 'AADSTS50020 Hunting: Unauthorized External Guest Access Errors in Entra Logs',
    description: 'Hunt AADSTS50020 unauthorized external guest logs in Entra ID to spot personal Microsoft accounts probing SharePoint links and B2B tenant boundaries.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50020 external guest error',
    mitreId: 'T1078',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-10',
    directAnswer: 'AADSTS50020 (UserAccountNotInDirectory) indicates an external identity—either a personal Microsoft account or a work account from another Entra tenant—attempted to sign in to an application inside your tenant without being provisioned as a B2B guest. In hunting, monitor AADSTS50020 for unauthorized external enumeration, leaked SharePoint links, or attackers testing cross-tenant access.',
    intro: [
      'Unlike internal username typos (which return AADSTS50034), AADSTS50020 fires when an authenticated account from a different Microsoft directory or consumer service (Outlook.com, Live.com, Hotmail) knocks on one of your single-tenant apps or SharePoint sites without an existing guest object.',
      'For incident responders, AADSTS50020 highlights two distinct risks: accidental data-sharing leaks where internal staff forward private SharePoint links externally, and deliberate reconnaissance where threat actors test whether an organization’s B2B guest self-service or multi-tenant apps let outsiders enumerate resources.'
    ],
    deepDive: [
      'Pay close attention to homeTenantId and appDisplayName on 50020 events. Consumer MSA tenant ID (9188040d-6c67-4c5b-b112-36a304b66dad) indicates personal Microsoft accounts accidentally—or intentionally—opening corporate apps, whereas repeated probes from an unfamiliar external commercial tenant GUID against Azure Portal or internal admin apps warrant cross-tenant restriction review.',
      'Note that misconfigured multi-tenant SaaS SSO apps or employees leaving personal browsers logged into Hotmail while opening Outlook Web generate steady low-severity 50020 background noise; anchor hunting alerts on volume, sensitive apps, and foreign VPS ASNs.'
    ],
    scenario: 'At 15:30 UTC, seven distinct personal Microsoft accounts from 198.51.100.193 attempt to open an executive Finance SharePoint portal within five minutes, all failing with AADSTS50020. Reviewing AuditVane highlights AV-006 anomalies and reveals the link likely circulated externally; IR audits SharePoint sharing logs (AV-010) to confirm no AnonymousLinkCreated permission existed on that site.',
    fieldTable: [
      ['status.errorCode = 50020', 'External user not provisioned as B2B guest', 'Confirms resource tenant rejected outsider'],
      ['homeTenantId', 'Origin tenant GUID (or consumer MSA GUID)', '9188040d... marks personal Microsoft account'],
      ['appDisplayName', 'Internal app or SharePoint site targeted', 'Admin portals hit by outsiders escalate priority'],
      ['ipAddress / ASN', 'External network attempting access', 'Single VPS cycling multiple external accounts = recon'],
      ['userPrincipalName', 'External email attempting entry', 'Check for personal emails receiving corporate links'],
      ['crossTenantAccessType', 'Attempted collaboration path', 'Tracks B2B configuration exposure']
    ],
    comparisonTitle: 'Everyday MSA Mix-Up vs. External Link Leakage / Probing',
    comparisonHeaders: ['Characteristic', 'Employee Browser Cookie Mix-Up', 'External Recon / Leaked Link'],
    comparisonRows: [
      ['Account Type', 'Employee’s own Outlook.com in work browser', 'Unknown Hotmail/Gmail/foreign tenant accounts'],
      ['Target App', 'Office 365 portal, Teams, or Outlook Web', 'Confidential SharePoint, Azure Portal, or VPN SSO'],
      ['Volume', '1–2 hits from employee office/home IP', 'Multiple outsiders hitting same site/app URL'],
      ['Remediation', 'Use separate browser profiles / InPrivate', 'Audit sharing links (AV-010) & tighten B2B allowlists']
    ],
    jsonTitle: 'Entra ID AADSTS50020 Unauthorized External Guest JSON',
    jsonSample: '{\n  "id": "signin-50020-d24",\n  "createdDateTime": "2026-12-07T15:30:11Z",\n  "userPrincipalName": "outsider04@example.invalid",\n  "homeTenantId": "9188040d-6c67-4c5b-b112-36a304b66dad",\n  "appDisplayName": "Office 365 SharePoint Online",\n  "ipAddress": "198.51.100.193",\n  "conditionalAccessStatus": "notApplied",\n  "status": {\n    "errorCode": 50020,\n    "failureReason": "User account from identity provider does not exist in tenant and cannot access the application."\n  }\n}',
    jsonWalkthrough: [
      'The consumer MSA tenant GUID (9188040d-6c67-4c5b-b112-36a304b66dad) paired with SharePoint Online tells analysts an outsider using a personal Microsoft account followed a corporate link into your tenant.'
    ],
    commandTitle: 'KQL Hunt for External Tenant / MSA Probes Returning AADSTS50020',
    commandSample: '// Group repeated 50020 hits by targeted app and home tenant\nSigninLogs\n| where TimeGenerated > ago(14d) and ResultType == "50020"\n| summarize Hits=count(), Outsiders=dcount(UserPrincipalName), IPs=make_set(IPAddress, 5) by AppDisplayName, HomeTenantId\n| where Outsiders >= 3 or AppDisplayName has_any ("Azure Portal", "Admin", "VPN")\n| order by Outsiders desc, Hits desc',
    commandOutputTitle: 'Sample KQL External 50020 Summary',
    commandOutputSample: 'AppDisplayName                HomeTenantId                         Outsiders Hits IPs\n--------------                ------------                         --------- ---- ---\nOffice 365 SharePoint Online  9188040d-6c67-4c5b-b112-36a304b66dad 7         11   ["198.51.100.193"]',
    triageSteps: [
      'Load Entra Sign-In JSON exports into AuditVane and isolate 50020 records touching sensitive internal apps.',
      'Separate consumer MSA tenant IDs (9188040d-6c67-4c5b-b112-36a304b66dad) from commercial partner tenants.',
      'Check SharePoint/OneDrive sharing logs in Purview UAL (AV-010) to verify no anonymous links exposed internal folders.',
      'Tighten Cross-Tenant Access Settings to restrict external B2B collaboration to approved partner domains.'
    ],
    verificationChecklist: [
      'Verified zero unauthorized B2B guest invitations were accepted for the flagged accounts.',
      'Audited SharePoint AnonymousLinkCreated events for targeted sites.',
      'Confirmed internal admin apps remain strictly single-tenant.'
    ],
    pitfalls: [
      'Employees forwarding corporate SharePoint URLs to their personal email generate routine 50020 blocks—always confirm whether DLP should alert on personal-address sharing too.',
      'Do not confuse 50020 with 50034; 50020 involves an existing external account rejected by your tenant boundary.'
    ],
    faqs: [
      { q: 'What does AADSTS50020 mean for SharePoint links?', a: 'It means an external user clicked a tenant-restricted SharePoint URL while logged into a personal or foreign work account lacking guest access.' },
      { q: 'Does AADSTS50020 expose internal tenant data?', a: 'No data is returned on 50020; Entra blocks token issuance before the app opens, though repeated attempts can signal a leaked private link.' },
      { q: 'How do I tell if a 50020 caller used a personal Microsoft account?', a: 'Check homeTenantId in raw JSON: 9188040d-6c67-4c5b-b112-36a304b66dad represents personal Microsoft Accounts (MSA).' }
    ],
    relatedSlugs: [
      'crosstenantaccesstype-b2b-sign-in-forensics',
      'aadsts50158-external-security-challenge-entra',
      'aadsts50034-user-not-found-enum-hunting'
    ]
  },
  {
    slug: 'aadsts50034-user-not-found-enum-hunting',
    layoutVariant: 'playbook',
    seoTitle: 'AADSTS50034 User Not Found Enum Guide',
    title: 'AADSTS50034 Forensics: Hunting Username Enumeration Sweeps in Entra ID Logs',
    description: 'Detect AADSTS50034 user-not-found bursts in Entra ID sign-in logs to uncover directory enumeration, OSINT wordlist sprays, and pre-attack recon.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50034 user not found',
    mitreId: 'T1589',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-11',
    directAnswer: 'AADSTS50034 (UserAccountNotFound) means the supplied username does not match any account in the Microsoft Entra ID directory. In SOC monitoring, sudden waves of AADSTS50034 across sequential email patterns (john.smith, jsmith, admin, finance) from rotating external IPs indicate pre-attack username enumeration—allowing defenders to spot incoming password sprays before valid accounts are hit.',
    intro: [
      'Before launching a targeted password spray or phishing wave, threat actors validate which employee email addresses actually exist in a Microsoft 365 tenant. Whenever those guesses miss real directory entries and hit authentication endpoints directly, Microsoft Entra ID writes status.errorCode 50034.',
      'Because non-existent usernames carry zero risk of direct compromise, analysts frequently discard 50034 noise. Yet treating AADSTS50034 as an early-warning tripwire reveals an adversary’s source ASNs, naming-convention wordlists, and client tooling minutes or hours before they pivot to real accounts with AADSTS50126 and AADSTS50074.'
    ],
    deepDive: [
      'Distinguish normal typos from reconnaissance sweeps using distinct-username cardinality per IP or ASN. A legitimate worker mistyping their own name generates 1 to 3 near-duplicate hits (like missing a letter). An enumeration script fires 30 to 500 alphabetical or dictionary permutations (sales, payroll, helpdesk, svc_backup) across a brief window.',
      'Always pivot from the IPs and ASNs discovered in a 50034 sweep across the exact same time window for AADSTS50126, AADSTS50074, and AADSTS50057—those hits show which guesses landed on real employee or disabled accounts.'
    ],
    scenario: 'At 01:15 UTC, 165 role-based and alphabetical guesses (billing1@, ap@, devops@, cfo-backup@) against contoso-demo.invalid hit AADSTS50034 from 203.0.113.29 via OfficeHome. AuditVane flags AV-006 bursts; pivoting on 203.0.113.29 exposes 18 matching AADSTS50126 hits on real staff immediately afterward, giving SOC early warning to block the campaign ASN before spraying expanded.',
    fieldTable: [
      ['status.errorCode = 50034', 'Username does not exist in directory', 'Dictionary/pattern spread signals recon sweep'],
      ['userPrincipalName', 'Guessed email string submitted', 'Sequential or role-based names expose wordlist'],
      ['ipAddress / autonomousSystemNumber', 'Network scanning directory usernames', 'Pivot same ASN to spot hits on real accounts'],
      ['userAgent', 'Automation library or spoofed browser', 'Scripted UA confirms automated enumeration'],
      ['clientAppUsed', 'Entry point queried by scanner', 'ROPC / Other clients target unmonitored endpoints'],
      ['distinct UPN count', 'Unique invalid names tested per window', '30+ unique misses in 15m = high-signal scan']
    ],
    comparisonTitle: 'User Typo vs. Directory Enumeration Campaign (AADSTS50034)',
    comparisonHeaders: ['Metric', 'Employee Login Typo', 'Pre-Attack Enumeration Sweep'],
    comparisonRows: [
      ['Unique Names Tried', '1–2 slight spelling mistakes', '25–500+ dictionary/role permutations'],
      ['Edit Distance', '1–2 characters off real UPN', 'Unrelated departments, generic admin/svc names'],
      ['Origin IP', 'Known corporate or home ISP', 'Hosting VPS or rotating residential proxy ASN'],
      ['Adjacent Telemetry', 'Followed by errorCode 0 from same user', 'Followed by 50126/50057/50074 on valid UPNs']
    ],
    jsonTitle: 'Entra ID AADSTS50034 Enumeration Probe JSON',
    jsonSample: '{\n  "id": "signin-50034-e25",\n  "createdDateTime": "2026-12-08T01:15:09Z",\n  "userPrincipalName": "cfo-backup@contoso-demo.invalid",\n  "appDisplayName": "OfficeHome",\n  "ipAddress": "203.0.113.29",\n  "autonomousSystemNumber": 64496,\n  "clientAppUsed": "Other clients",\n  "authenticationProtocol": "ropc",\n  "conditionalAccessStatus": "notApplied",\n  "status": {\n    "errorCode": 50034,\n    "failureReason": "The user account cfo-backup@contoso-demo.invalid does not exist in the directory."\n  }\n}',
    jsonWalkthrough: [
      'A single invalid guess like cfo-backup@contoso-demo.invalid over ropc means nothing alone—grouped across 165 dictionary names on ASN 64496, it gives SOC exact early warning of an active spray.'
    ],
    commandTitle: 'KQL Hunt Pivoting From 50034 Recon Scans to Real Target Hits',
    commandSample: '// Catch ASNs probing 20+ invalid usernames and show any valid accounts they also touched\nlet EnumASNs = SigninLogs | where TimeGenerated > ago(24h) and ResultType == "50034" | summarize Misses=dcount(UserPrincipalName) by AutonomousSystemNumber | where Misses >= 20 | project AutonomousSystemNumber;\nSigninLogs | where TimeGenerated > ago(24h) and AutonomousSystemNumber in (EnumASNs)\n| summarize Misses50034=countif(ResultType=="50034"), BadPwd50126=countif(ResultType=="50126"), ValidMFA=countif(ResultType in ("50074","50076","0")) by AutonomousSystemNumber, IPAddress\n| order by ValidMFA desc, BadPwd50126 desc',
    commandOutputTitle: 'Sample KQL Recon-to-Spray Correlation',
    commandOutputSample: 'AutonomousSystemNumber IPAddress     Misses50034 BadPwd50126 ValidMFA\n---------------------- ---------     ----------- ----------- --------\n64496                  203.0.113.29  165         18          0',
    triageSteps: [
      'Load Entra Sign-In JSON exports into AuditVane and group 50034 hits by ASN and IP address.',
      'Pivot on every scanning IP/ASN for 50126, 50057, 50074, 50076, and errorCode 0 hits on real accounts.',
      'Check if generic aliases (admin, finance, hr, payroll) appeared in the probe list to alert high-risk teams.',
      'Ensure Smart Lockout and Conditional Access block legacy auth and ROPC endpoints.'
    ],
    verificationChecklist: [
      'Verified scanning ASNs did not strike valid passwords (50074/50076/0) on real accounts.',
      'Checked disabled accounts (50057) hit by the same enumeration wave.',
      'Documented external IPs for temporary Named Location monitoring or threat-intel enrichment.'
    ],
    pitfalls: [
      'Remember that some unauthenticated enumeration tools probe public GetCredentialType endpoints rather than completing sign-in—those probes will not emit 50034, so never treat zero 50034 as proof no recon occurred.',
      'Avoid alerting on single employee typo 50034 rows; threshold on distinct invalid UPNs per IP/ASN.'
    ],
    faqs: [
      { q: 'Does AADSTS50034 mean an account was compromised?', a: 'No—it means the submitted username did not exist in your tenant. Its value is early detection of reconnaissance waves before real users get sprayed.' },
      { q: 'How does AADSTS50034 differ from AADSTS50020?', a: '50034 means the user does not exist in your directory at all; 50020 means a real external/personal Microsoft account attempted entry without guest provisioning.' },
      { q: 'Why do attackers still cause 50034 waves?', a: 'When spraying outdated OSINT dumps or permuting name lists against ROPC/login endpoints, invalid guesses inevitably trigger 50034.' }
    ],
    relatedSlugs: [
      'aadsts50126-invalid-credentials-spray-hunting',
      'aadsts50056-invalid-null-password-entra-logs',
      'aadsts50057-disabled-account-sign-in-hunting'
    ]
  },
  {
    slug: 'aadsts50199-cmsi-interrupt-aitm-correlation',
    layoutVariant: 'reference',
    seoTitle: 'AADSTS50199 CmsiInterrupt AiTM Guide',
    title: 'AADSTS50199 Reference: CmsiInterrupt Prompts & AiTM Correlation in Entra Logs',
    description: 'Decode AADSTS50199 CmsiInterrupt security confirmation prompts in Entra ID logs to spot native-app OAuth phishing, device code abuse, and AiTM chains.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS50199 CmsiInterrupt',
    mitreId: 'T1528',
    relatedRules: ['AV-006', 'AV-003'],
    readTime: '6 min read',
    published: '2026-12-09',
    updated: '2026-12-12',
    directAnswer: 'AADSTS50199 (CmsiInterrupt) is an informational Entra ID security confirmation prompt asking "Are you trying to sign in to {app}?"—triggered when a user signs into a native/desktop application via a system browser or untrusted redirect context. In DFIR, correlate unexpected AADSTS50199 events with Device Code Flow, FOCI phishing, and rapid automated AiTM proxy approvals.',
    intro: [
      'To defend users from silently handing tokens to spoofed native apps or hijacked custom URI schemes, Microsoft Entra ID displays an explicit confirmation interstitial ("Are you trying to sign in to...") whenever a non-safelisted client launches authentication in a shared browser context. Behind the scenes, that pause writes status.errorCode 50199 (CmsiInterrupt).',
      'Like AADSTS50140 (KMSI), AADSTS50199 frequently vanishes inside dashboards tuned only for outright failures. Yet in modern phishing campaigns abusing Microsoft Office, Azure CLI, or Microsoft Graph Command Line Tools client IDs, 50199 marks the exact warning screen an attacker tricked or scripted a victim through.'
    ],
    deepDive: [
      'Pay special attention to appDisplayName whenever 50199 fires on a non-technical employee. An accountant or HR specialist suddenly hitting CmsiInterrupt for "Microsoft Azure CLI," "Visual Studio Code," or "Microsoft Authentication Broker" from a foreign IP strongly points to Device Code phishing, AitM proxy spoofing, or illicit OAuth brokerage.',
      'Checking the delay between AADSTS50199 and the following errorCode 0 under the same correlationId also exposes automated proxy toolkits clicking Continue programmatically inside milliseconds.'
    ],
    scenario: 'At 12:14:02 UTC, a marketing coordinator (mktg.coord@contoso-demo.invalid) emits AADSTS50199 for Microsoft Azure PowerShell from 198.51.100.149. Less than one second later, errorCode 0 succeeds with originalTransferMethod = none and clientAppUsed = Browser. Loading the JSON into AuditVane surfaces AV-006 alongside anomalous app targeting, revealing an OAuth phishing lure impersonating a document viewer to grab CLI tokens.',
    fieldTable: [
      ['status.errorCode = 50199', 'CmsiInterrupt confirmation screen shown', 'User asked to verify target app before token grant'],
      ['appDisplayName / appId', 'Client app named on warning screen', 'CLI/PowerShell/Broker on non-IT staff = urgent'],
      ['correlationId', 'Links CmsiInterrupt to final 0 token issue', 'Sub-second confirmation suggests scripted bypass'],
      ['ipAddress / ASN', 'Network displaying confirmation page', 'VPS/proxy IP separates AiTM from real desktop SSO'],
      ['userAgent', 'Browser or kit answering prompt', 'Headless/script UA flags automated proxy kit'],
      ['deviceDetail.isCompliant', 'Managed endpoint indicator', 'Unmanaged browser + CLI appId = high risk']
    ],
    comparisonTitle: 'Legitimate Native App CmsiInterrupt vs. OAuth / AiTM Abuse',
    comparisonHeaders: ['Factor', 'Expected IT / Native App Login', 'Phishing / AiTM Abuse'],
    comparisonRows: [
      ['User Persona', 'Developer or admin opening CLI / desktop tool', 'Finance, HR, or sales user hitting Azure CLI / Graph'],
      ['Confirm Latency', '2–15s for user to read app name and click', 'Under 1s automated POST or victim guided on phone'],
      ['Origin IP', 'Employee corporate/home egress', 'Foreign VPS, CDN worker, or proxy exit node'],
      ['Post-0 Behavior', 'Normal resource access matching user role', 'Immediate MailItemsAccessed or My Sign-Ins pivot']
    ],
    jsonTitle: 'Entra ID AADSTS50199 CmsiInterrupt JSON Payload',
    jsonSample: '{\n  "id": "signin-50199-f26",\n  "createdDateTime": "2026-12-09T12:14:02Z",\n  "userPrincipalName": "mktg.coord@contoso-demo.invalid",\n  "appDisplayName": "Microsoft Azure PowerShell",\n  "ipAddress": "198.51.100.149",\n  "correlationId": "ee55ff66-0000-4000-8000-501990000026",\n  "clientAppUsed": "Browser",\n  "conditionalAccessStatus": "success",\n  "status": {\n    "errorCode": 50199,\n    "failureReason": "For security reasons, user confirmation is required for this sign-in. Please repeat the sign-in process.",\n    "additionalDetails": "CmsiInterrupt confirmation prompt displayed to verify target application."\n  }\n}',
    jsonWalkthrough: [
      'A marketing user encountering CmsiInterrupt specifically for Microsoft Azure PowerShell from 198.51.100.149 is a smoking-gun indicator of first-party client-ID phishing.'
    ],
    commandTitle: 'KQL Query Flagging Unusual AADSTS50199 First-Party CLI Prompts',
    commandSample: '// Detect 50199 confirmation interrupts for developer/CLI apps on non-admin users\nSigninLogs\n| where TimeGenerated > ago(14d) and ResultType == "50199"\n| where AppDisplayName has_any ("PowerShell", "Azure CLI", "Graph Command Line", "Authentication Broker")\n| project TimeGenerated, UserPrincipalName, AppDisplayName, IPAddress, UserAgent, CorrelationId, IsCompliant=DeviceDetail.isCompliant\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Suspicious CmsiInterrupt Table',
    commandOutputSample: 'TimeGenerated        UserPrincipalName               AppDisplayName              IPAddress       IsCompliant\n-------------        -----------------               --------------              ---------       -----------\n2026-12-09T12:14:02Z mktg.coord@contoso-demo.invalid Microsoft Azure PowerShell  198.51.100.149  false',
    triageSteps: [
      'Load Entra Sign-In JSON exports into AuditVane and search errorCode 50199 alongside unusual appDisplayName entries.',
      'Correlate correlationId against the trailing errorCode 0 to measure approval speed and verify IP consistency.',
      'Interview the user if a developer/CLI appId appeared without an IT support ticket.',
      'Revoke sessions via Revoke-MgUserSignInSession and block unauthorized client apps if phishing is confirmed.'
    ],
    verificationChecklist: [
      'Verified no unauthorized CLI/PowerShell refresh token remained active.',
      'Audited Entra Directory Audits for OAuth consents (AV-005) and MFA edits (AV-004).',
      'Confirmed non-admin staff cannot freely consent to high-risk Graph scopes.'
    ],
    pitfalls: [
      'Entra also emits benign AADSTS50199 events during legitimate macOS/iOS Company Portal and desktop SSO transitions—always pair appDisplayName with user role and IP baseline.',
      'Do not filter out 50199 as "user error" noise when building AiTM hunting pipelines.'
    ],
    faqs: [
      { q: 'What does CmsiInterrupt stand for in AADSTS50199?', a: 'It is Microsoft Entra ID’s security confirmation prompt asking the user to explicitly confirm they intended to sign into the named application.' },
      { q: 'Why do first-party phishing lures trigger AADSTS50199?', a: 'Lures impersonating native clients like Azure CLI, PowerShell, or Office via web redirects trip Entra’s cross-app confirmation check.' },
      { q: 'Are credentials already verified before 50199 appears?', a: 'In standard interactive flows, primary auth and Conditional Access have already evaluated or are completing when the user sees the confirmation dialog.' }
    ],
    relatedSlugs: [
      'aadsts50140-kmsi-interrupt-aitm-analysis',
      'originaltransfermethod-device-code-qr-logs',
      'aadsts70016-device-code-pending-polling-logs'
    ]
  },
  {
    slug: 'aadsts53000-compliant-device-required-ca-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'AADSTS53000 Compliant Device CA Guide',
    title: 'AADSTS53000 Walkthrough: Triaging Non-Compliant Device CA Blocks in Entra',
    description: 'Diagnose AADSTS53000 compliant-device Conditional Access blocks in Entra ID logs to catch unmanaged attacker sessions masquerading as employee laptops.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS53000 compliant device',
    mitreId: 'T1078',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-09',
    updated: '2026-12-12',
    directAnswer: 'AADSTS53000 (DeviceNotCompliant) means Conditional Access blocked sign-in because the requesting device is not marked compliant by Microsoft Intune or a partner MDM. In DFIR triage, compare deviceDetail.deviceId and source IP: an employee whose OS patch lapsed differs sharply from a foreign attacker passing valid credentials or stolen cookies from an unmanaged machine.',
    intro: [
      'Requiring Intune device compliance in Conditional Access serves as one of the most reliable backstops against AiTM reverse-proxy phishing. Even when a user surrenders both password and MFA push to an attacker, the attacker’s external browser or Linux VM cannot satisfy Intune compliance attestation—stopping token issuance with status.errorCode 53000.',
      'During incident response, AADSTS53000 carries crucial password-hygiene consequences: because Entra verifies primary authentication (and often MFA) before evaluating Intune device compliance, every external AADSTS53000 hit from an unknown IP demands immediate credential rotation.'
    ],
    deepDive: [
      'Read deviceDetail carefully in raw Sign-In JSON. A genuine corporate laptop falling out of compliance still populates deviceDetail.deviceId, displays trustType = AzureAd or ServerAd, and arrives from the employee’s typical ISP. An adversary replaying stolen credentials or cookies shows empty deviceId, isManaged = false, and an unfamiliar VPS or residential-proxy IP.',
      'Also watch for Intune compliance grace periods or mobile browser exceptions; check whether the same attacker IP succeeded against any cloud app excluded from the compliance CA rule.'
    ],
    scenario: 'At 21:03 UTC, a procurement manager (proc.mgr@contoso-demo.invalid) emits AADSTS53000 targeting Outlook Web from 192.0.2.129 with blank deviceId and Linux OS. Meanwhile, the manager’s enrolled Windows laptop (deviceId populated, isCompliant = true) worked normally from 203.0.113.15 earlier that evening. AuditVane alerts on AV-006 and AV-009—compliance CA stopped the breach, and IR immediately rotates the compromised password.',
    fieldTable: [
      ['status.errorCode = 53000', 'Device failed Intune compliance requirement', 'Blocks unmanaged attacker browsers post-auth'],
      ['deviceDetail.deviceId', 'Entra device object identifier', 'Blank ID signals completely unknown attacker host'],
      ['deviceDetail.isManaged', 'MDM enrollment flag', 'False on unknown host elevates incident urgency'],
      ['deviceDetail.isCompliant', 'Intune compliance verdict', 'Check Intune portal if deviceId is corporate'],
      ['appliedConditionalAccessPolicies[]', 'CA policy requiring compliant device', 'Verifies which grant control blocked login'],
      ['ipAddress / riskLevelDuringSignIn', 'Source IP and risk assessment', 'Foreign IP + 53000 = valid password leaked']
    ],
    comparisonTitle: 'Lapsed Corporate Laptop vs. External Attacker Blocked by 53000',
    comparisonHeaders: ['Field', 'Out-of-Compliance Employee Device', 'External Attacker Replay'],
    comparisonRows: [
      ['deviceDetail.deviceId', 'Populated GUID matching Intune inventory', 'Empty / null or unrecognized personal device'],
      ['operatingSystem / Browser', 'Matches employee assigned Windows/macOS/iOS', 'Linux VM, Python script, or stale spoofed UA'],
      ['Source IP / ASN', 'Home ISP or office corporate NAT', 'Foreign hosting VPS or anonymized proxy'],
      ['Action Required', 'Sync Company Portal / apply OS patch', 'Reset password, revoke sessions, check app exclusions']
    ],
    jsonTitle: 'Entra ID AADSTS53000 Non-Compliant Device Block JSON',
    jsonSample: '{\n  "id": "signin-53000-g27",\n  "createdDateTime": "2026-12-09T21:03:45Z",\n  "userPrincipalName": "proc.mgr@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "192.0.2.129",\n  "deviceDetail": { "deviceId": "", "operatingSystem": "Linux", "browser": "Chrome 131.0", "isCompliant": false, "isManaged": false },\n  "conditionalAccessStatus": "failure",\n  "riskLevelDuringSignIn": "high",\n  "status": {\n    "errorCode": 53000,\n    "failureReason": "Your device is required to be managed to access this resource.",\n    "additionalDetails": "The device did not satisfy the Intune compliant device Conditional Access grant control."\n  }\n}',
    jsonWalkthrough: [
      'A high-risk Linux sign-in with an empty deviceId reaching 53000 proves Conditional Access compliance checks stopped a valid-credential or cookie takeover attempt.'
    ],
    commandTitle: 'KQL Hunt Separating Unknown-Device 53000 Attacks From Intune Drift',
    commandSample: '// Isolate 53000 blocks lacking any known deviceId (high-signal unmanaged replay)\nSigninLogs\n| where TimeGenerated > ago(7d) and ResultType == "53000"\n| where isempty(DeviceDetail.deviceId) or RiskLevelDuringSignIn in ("medium", "high")\n| project TimeGenerated, UserPrincipalName, IPAddress, OS=DeviceDetail.operatingSystem, RiskLevelDuringSignIn, AppDisplayName\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Unmanaged 53000 Alert',
    commandOutputSample: 'TimeGenerated        UserPrincipalName               IPAddress     OS     RiskLevel AppDisplayName\n-------------        -----------------               ---------     --     --------- --------------\n2026-12-09T21:03:45Z proc.mgr@contoso-demo.invalid   192.0.2.129   Linux  high      Office 365 Exchange Online',
    triageSteps: [
      'Load Entra Sign-In JSON exports into AuditVane and filter errorCode 53000 / AV-006.',
      'Check whether deviceDetail.deviceId exists in your Intune inventory or came back completely empty.',
      'For empty deviceIds from foreign IPs, treat the event as a confirmed password/cookie leak: reset password and revoke sessions.',
      'Search all apps for errorCode 0 from the same IP to confirm zero CA exclusions let the attacker inside.'
    ],
    verificationChecklist: [
      'Verified no CA policy exclusions allowed the flagged IP into Exchange, SharePoint, or OAuth apps.',
      'Reset user password and revoked tokens for every empty-deviceId foreign 53000 event.',
      'Confirmed Intune compliance check-in health for legitimate corporate endpoints.'
    ],
    pitfalls: [
      'Remember that some unmanaged browsers (Chrome without SSO extension, Firefox) omit deviceId even on compliant laptops—check OS, IP, and User-Agent before escalating.',
      'Avoid granting broad CA exclusions for "troubleshooting 53000," which immediately reopens AiTM exposure.'
    ],
    faqs: [
      { q: 'Does AADSTS53000 mean the attacker already had the password?', a: 'Frequently yes—Entra evaluates device compliance Conditional Access grant controls after primary authentication passes, so reset the password if the IP is unauthorized.' },
      { q: 'How does AADSTS53000 stop AiTM phishing?', a: 'An AiTM reverse proxy cannot forward a corporate device’s TPM-bound Intune compliance claim, causing token issuance to fail with 53000.' },
      { q: 'What is the difference between 53000 and 50097?', a: '53000 means the Conditional Access Require Compliant Device grant control failed; 50097 means device authentication was missing during policy evaluation.' }
    ],
    relatedSlugs: [
      'aadsts50097-device-auth-required-entra-logs',
      'aadsts53001-domain-joined-device-required-logs',
      'aadsts53002-managed-app-required-ca-forensics'
    ]
  },
  {
    slug: 'aadsts53001-domain-joined-device-required-logs',
    layoutVariant: 'hunting',
    seoTitle: 'AADSTS53001 Hybrid Joined Device Guide',
    title: 'AADSTS53001 Hunting: Domain-Joined Device Required Blocks in Entra ID Logs',
    description: 'Hunt AADSTS53001 Hybrid Entra joined device blocks in Entra ID sign-in logs to spot external token replays, stale device certs, and CA policy gaps.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS53001 domain joined',
    mitreId: 'T1550',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-13',
    directAnswer: 'AADSTS53001 (DeviceNotDomainJoined) indicates Conditional Access denied access because the device is not Microsoft Entra Hybrid Joined (domain joined) as required by tenant policy. In threat hunting, external AADSTS53001 blocks confirm stolen credentials or session tokens collided with corporate-device restrictions—prompting password reset and checks for excluded cloud apps.',
    intro: [
      'Enterprises transitioning from on-premises Active Directory frequently protect core SaaS workloads using the "Require Hybrid Microsoft Entra joined device" Conditional Access grant control. When a non-domain-joined host—personal laptop, Linux VM, or reverse-proxy server—attempts access, Entra halts the login with status.errorCode 53001.',
      'Like AADSTS53000, AADSTS53001 is often dismissed by helpdesk teams as a routine VPN or personal-device block. For SOC hunters, however, spotting 53001 from an external VPS IP exposes attackers who passed primary password and MFA gates only to bounce off domain-join enforcement.'
    ],
    deepDive: [
      'Inspect deviceDetail.trustType and deviceDetail.deviceId inside raw JSON. Legitimate Windows workstations failing domain join usually show trustType = Workplace (Entra registered instead of Hybrid Joined) after an AD computer object rename or broken SCP sync. External attackers display empty trustType, unmanaged Linux or macOS strings, and foreign autonomous system numbers.',
      'Bear in mind that Hybrid Entra Join enforcement does not natively protect pure macOS, iOS, or Android clients—so verify your Conditional Access policies combine compliant-device controls rather than relying on Hybrid Join alone.'
    ],
    scenario: 'At 07:19 UTC, a payroll administrator (pay.admin@contoso-demo.invalid) emits AADSTS53001 from 198.51.100.89 running Edge on an unmanaged Windows host lacking deviceId against SharePoint Online. AuditVane raises AV-006 and highlights trustType mismatch versus the admin’s corporate Hybrid-Joined desktop. IR resets the password immediately and checks Exchange for any apps excluded from the Hybrid-Join policy.',
    fieldTable: [
      ['status.errorCode = 53001', 'Device not Hybrid Entra joined', 'Blocks unmanaged hosts & AiTM reverse proxies'],
      ['deviceDetail.trustType', 'ServerAd vs AzureAd vs Workplace', 'Empty/Workplace fails Hybrid Join check'],
      ['deviceDetail.deviceId', 'Directory device object GUID', 'Blank GUID flags unknown attacker host'],
      ['ipAddress / ASN', 'Network lacking Hybrid Join proof', 'Hosting VPS or proxy confirms external threat'],
      ['userAgent', 'Browser/OS presenting session', 'Linux/script UA contrasts with Windows fleet'],
      ['appliedConditionalAccessPolicies[]', 'Rule enforcing Hybrid Join grant', 'Identifies exact CA rule stopping session']
    ],
    comparisonTitle: 'Broken Hybrid Sync vs. Attacker Blocked by AADSTS53001',
    comparisonHeaders: ['Signal', 'Workstation Join Issue', 'Unauthorized External Replay'],
    comparisonRows: [
      ['trustType / deviceId', 'Workplace or stale ServerAd GUID', 'Empty deviceId, no trustType'],
      ['Location / ISP', 'Corporate branch NAT or known employee ISP', 'Foreign hosting VPS or anonymized proxy'],
      ['Frequency', 'Repeats on laptop startup / dsregcmd error', 'Isolated spike across OWA/SharePoint/Azure'],
      ['Remediation', 'Repair Hybrid Join (dsregcmd /status)', 'Reset password, revoke sessions, check exclusions']
    ],
    jsonTitle: 'Entra ID AADSTS53001 Hybrid Join Block JSON Payload',
    jsonSample: '{\n  "id": "signin-53001-h28",\n  "createdDateTime": "2026-12-10T07:19:33Z",\n  "userPrincipalName": "pay.admin@contoso-demo.invalid",\n  "appDisplayName": "Office 365 SharePoint Online",\n  "ipAddress": "198.51.100.89",\n  "deviceDetail": { "deviceId": "", "trustType": "", "operatingSystem": "Windows10", "isCompliant": false, "isManaged": false },\n  "conditionalAccessStatus": "failure",\n  "riskLevelDuringSignIn": "high",\n  "status": {\n    "errorCode": 53001,\n    "failureReason": "Your device is required to be domain joined to access this resource.",\n    "additionalDetails": "Hybrid Microsoft Entra joined device requirement was not met."\n  }\n}',
    jsonWalkthrough: [
      'A high-risk Windows10 browser lacking both deviceId and trustType hitting SharePoint proves an external host—not a misconfigured office PC—tripped Hybrid Entra Join.'
    ],
    commandTitle: 'KQL Hunt for High-Risk External AADSTS53001 Replay Blocks',
    commandSample: '// Find 53001 blocks where no deviceId or trustType was presented\nSigninLogs\n| where TimeGenerated > ago(14d) and ResultType == "53001"\n| where isempty(DeviceDetail.deviceId) and RiskLevelDuringSignIn in ("medium", "high")\n| project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, RiskLevelDuringSignIn, UserAgent\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL External Hybrid-Join Block Output',
    commandOutputSample: 'TimeGenerated        UserPrincipalName              IPAddress       AppDisplayName                RiskLevel\n-------------        -----------------              ---------       --------------                ---------\n2026-12-10T07:19:33Z pay.admin@contoso-demo.invalid 198.51.100.89   Office 365 SharePoint Online  high',
    triageSteps: [
      'Import Sign-In JSON into AuditVane and filter AV-006 events showing errorCode 53001.',
      'Separate internal employees encountering dsregcmd/browser-extension issues from empty-deviceId foreign IPs.',
      'Rotate passwords and revoke sessions for every unrecognized external 53001 hit.',
      'Check if mobile browsers or cloud apps excluded from the Hybrid-Join policy accepted logins from the same IP.'
    ],
    verificationChecklist: [
      'Verified no excluded apps accepted tokens from the flagged 53001 IP.',
      'Confirmed Hybrid-Join CA policy pairs properly with Intune compliance for macOS/mobile.',
      'Reset password and revoked sessions for compromised accounts.'
    ],
    pitfalls: [
      'Chrome and Firefox users on properly Hybrid-Joined laptops frequently hit 53001 if SSO extensions or Windows account settings are disabled—verify browser metadata before escalating.',
      'Pure cloud Entra-Joined devices (AzureAd) fail policies configured strictly for Hybrid Join (ServerAd); include Compliant Device or both grants during migration.'
    ],
    faqs: [
      { q: 'Does AADSTS53001 mean credentials were already validated?', a: 'Yes—device-join Conditional Access grant checks execute post-authentication, so an unrecognized external 53001 warrants immediate password reset.' },
      { q: 'Can Hybrid Entra Join defend against AiTM cookie theft?', a: 'Yes, an attacker replaying stolen cookies outside the joined Windows workstation lacks the PRT device claim and fails with 53001.' },
      { q: 'What is the difference between trustType ServerAd and AzureAd?', a: 'ServerAd indicates Hybrid Entra Joined (synced from on-prem AD), while AzureAd indicates cloud-only Microsoft Entra Joined.' }
    ],
    relatedSlugs: [
      'aadsts53000-compliant-device-required-ca-logs',
      'aadsts50097-device-auth-required-entra-logs',
      'entra-token-protection-bound-token-logs'
    ]
  },
  {
    slug: 'aadsts53002-managed-app-required-ca-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'AADSTS53002 Managed App CA Forensics',
    title: 'AADSTS53002 Forensics: Approved Client App & Intune MAM Blocks in Entra',
    description: 'Analyze AADSTS53002 approved client app Conditional Access blocks in Entra ID logs to spot legacy scripts, unapproved mobile clients, and replay attempts.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS53002 managed app required',
    mitreId: 'T1550',
    relatedRules: ['AV-006', 'AV-003'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-13',
    directAnswer: 'AADSTS53002 (ApplicationUsedIsNotAnApprovedApp) indicates Conditional Access blocked sign-in because the policy required an approved client app or Intune App Protection Policy (MAM), which the calling browser or client lacked. In DFIR, unexpected AADSTS53002 events reveal attackers attempting to use stolen credentials or tokens inside native mail apps, scripts, or unmanaged mobile browsers.',
    intro: [
      'BYOD environments rely heavily on Microsoft Intune App Protection Policies (MAM) and approved client app rules inside Conditional Access so employees access mail only through managed Outlook Mobile or Edge Mobile rather than arbitrary third-party mail clients. Violating that policy produces status.errorCode 53002.',
      'During incident response, AADSTS53002 flags a crucial bypass attempt: an attacker who could not crack corporate Windows MDM compliance pivots to spoofing an iOS or Android User-Agent to sneak inside Outlook Mobile—only to hit the Intune MAM attestation wall.'
    ],
    deepDive: [
      'Pay attention to userAgent and clientAppUsed alongside 53002. A real employee accidentally opening Gmail on an iPhone or Apple Mail looks completely different from an attacker sending spoofed Mobile Safari headers through python-requests or node-fetch from a hosting VPS.',
      'Note that Microsoft deprecated the standalone "Require approved client app" grant control in favor of "Require app protection policy," though older tenants and policy templates still generate 53002 under both controls.'
    ],
    scenario: 'At 18:11 UTC, a regional director (reg.dir@contoso-demo.invalid) emits AADSTS53002 against Exchange Online from 203.0.113.225 claiming Android Mobile while running axios/1.7.4. Importing the JSON into AuditVane illuminates AV-003 and AV-006 simultaneously, proving a spoofed-mobile replay script collided with Intune App Protection Policy—and triggering password rotation and session revocation.',
    fieldTable: [
      ['status.errorCode = 53002', 'Client lacked approved app / MAM policy', 'Stops native/spoofed mobile clients post-auth'],
      ['userAgent', 'Claimed mobile browser or mail app', 'Spoofed iOS/Android UA via axios exposes replay'],
      ['clientAppUsed', 'Mobile Apps vs Browser classification', 'Third-party mail apps trigger MAM gate'],
      ['appDisplayName', 'Protected M365 workload targeted', 'Exchange Online or SharePoint targeted on mobile'],
      ['ipAddress / ASN', 'Network running unapproved client', 'Hosting VPS vs cellular carrier ISP'],
      ['appliedConditionalAccessPolicies[]', 'Specific MAM CA policy enforcing block', 'Names exact grant control that held']
    ],
    comparisonTitle: 'BYOD Apple Mail Block vs. Spoofed-Mobile Replay (AADSTS53002)',
    comparisonHeaders: ['Attribute', 'Employee Using Unapproved Mail App', 'Spoofed-Mobile Attacker Replay'],
    comparisonRows: [
      ['Source Network', 'Residential Wi-Fi or known cellular ASN', 'Foreign hosting VPS or proxy exit IP'],
      ['User-Agent', 'Native iOS/Android Mail or Chrome Mobile', 'HTTP library (axios/curl) or mismatched headers'],
      ['Timing & Frequency', 'Periodic background sync retries', 'Burst immediately after phish or AiTM capture'],
      ['SOC Action', 'Guide user to install Outlook / Edge Mobile', 'Reset password, revoke sessions, audit desktop apps']
    ],
    jsonTitle: 'Entra ID AADSTS53002 App Protection Block JSON',
    jsonSample: '{\n  "id": "signin-53002-i29",\n  "createdDateTime": "2026-12-10T18:11:40Z",\n  "userPrincipalName": "reg.dir@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "203.0.113.225",\n  "clientAppUsed": "Mobile Apps and Desktop clients",\n  "userAgent": "axios/1.7.4",\n  "conditionalAccessStatus": "failure",\n  "riskLevelDuringSignIn": "high",\n  "status": {\n    "errorCode": 53002,\n    "failureReason": "Application used is not an approved app.",\n    "additionalDetails": "The request did not meet the Conditional Access app protection policy requirement."\n  }\n}',
    jsonWalkthrough: [
      'Even when an attacker tries disguising traffic against mobile-scoped CA rules, axios/1.7.4 fails Intune App Protection attestation and surfaces directly inside AuditVane AV-003.'
    ],
    commandTitle: 'KQL Hunt for Spoofed or High-Risk AADSTS53002 Blocks',
    commandSample: '// Catch AADSTS53002 events with scripted UAs or elevated sign-in risk\nSigninLogs\n| where TimeGenerated > ago(14d) and ResultType == "53002"\n| where RiskLevelDuringSignIn in ("medium", "high") or UserAgent has_any ("axios", "python", "curl", "go-http")\n| project TimeGenerated, UserPrincipalName, IPAddress, UserAgent, ClientAppUsed, AppDisplayName\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Suspicious 53002 Alert',
    commandOutputSample: 'TimeGenerated        UserPrincipalName              IPAddress       UserAgent   ClientAppUsed\n-------------        -----------------              ---------       ---------   -------------\n2026-12-10T18:11:40Z reg.dir@contoso-demo.invalid   203.0.113.225   axios/1.7.4 Mobile Apps and Desktop clients',
    triageSteps: [
      'Import Entra Sign-In JSON exports into AuditVane and correlate 53002 hits with AV-003 and AV-006.',
      'Separate benign BYOD users opening Apple Mail from foreign VPS or scripted User-Agent attempts.',
      'Reset passwords and revoke tokens immediately if the 53002 source IP is unrecognized.',
      'Migrate legacy "approved client app" CA rules to "Require app protection policy" for consistent mobile attestation.'
    ],
    verificationChecklist: [
      'Verified compromised accounts received password reset and token revocation.',
      'Confirmed no alternative legacy or web apps exempted from MAM allowed entry.',
      'Audited Intune App Protection enrollment policies for BYOD coverage gaps.'
    ],
    pitfalls: [
      'Remember that attackers spoofing mobile User-Agents can bypass desktop-only CA rules if your mobile policy fails to enforce App Protection Policy (MAM) strictly.',
      'First-time BYOD setup briefly emits 53002 before Microsoft Authenticator/Broker finishes registering the app protection state.'
    ],
    faqs: [
      { q: 'Does AADSTS53002 stop mobile User-Agent spoofing attacks?', a: 'Yes—spoofing an iPhone or Android header cannot forge a cryptographic Intune App Protection broker claim, causing CA to block entry with 53002.' },
      { q: 'Why do legitimate BYOD employees see AADSTS53002?', a: 'They typically tried accessing company email or Teams via Apple Mail, Gmail, or an unmanaged browser instead of Outlook Mobile or Edge Mobile.' },
      { q: 'What replaced Require Approved Client App in Entra CA?', a: 'Microsoft deprecated the legacy Approved Client App control in favor of Require App Protection Policy (Intune MAM), which validates live app compliance.' }
    ],
    relatedSlugs: [
      'aadsts53000-compliant-device-required-ca-logs',
      'aadsts53003-conditional-access-block-triage',
      'spotting-suspicious-user-agents-python-axios-curl-in-entra-logs'
    ]
  },
  {
    slug: 'aadsts53003-conditional-access-block-triage',
    layoutVariant: 'reference',
    seoTitle: 'AADSTS53003 Conditional Access Triage',
    title: 'AADSTS53003 Reference: Triaging Explicit Conditional Access Blocks in Entra',
    description: 'Master AADSTS53003 Conditional Access block triage in Entra ID logs to spot compromised passwords stopped by geo-blocking, risk rules, or legacy blocks.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS53003 conditional access block',
    mitreId: 'T1078',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-11',
    updated: '2026-12-14',
    directAnswer: 'AADSTS53003 (BlockedByConditionalAccess) means an explicit Microsoft Entra Conditional Access policy blocked token issuance. Critically, most Conditional Access rules execute AFTER verifying the user’s password—meaning any AADSTS53003 from a blocked country, Tor exit node, or unrecognized IP confirms the password was valid (or a stolen cookie hit the gate) and demands immediate credential reset.',
    intro: [
      'Geo-blocking, risk-based blocks, and legacy-authentication denials generate thousands of AADSTS53003 rows every week across corporate tenants. That volume tempts busy SOC teams to label 53003 a "policy win" and auto-close every ticket.',
      'Auto-closing AADSTS53003 is dangerous because Conditional Access usually stops the attacker at the finish line—not the starting gate. When a foreign proxy IP trips your Country Block policy and hits 53003, Entra often validated the employee’s password FIRST, leaving the account exposed on unmanaged third-party apps or ready for residential-proxy evasion.'
    ],
    deepDive: [
      'To separate real credential compromise from harmless policy blocks (such as a traveling employee opening mail abroad), inspect three fields immediately: authenticationDetails[] (did Password show succeeded: true?), appliedConditionalAccessPolicies[] (did a Legacy Auth Block, Geo Block, or User Risk Block fire?), and riskLevelDuringSignIn.',
      'Be aware that legacy-auth block rules can sometimes fire BEFORE or AFTER password verification depending on client flow—so checking authenticationDetails[] removes guesswork instead of assuming every 53003 proved password exposure.'
    ],
    scenario: 'A tenant geo-blocks non-operating countries via Conditional Access. On Friday night, accounts.payable@contoso-demo.invalid triggers AADSTS53003 from 198.51.100.212 with appliedConditionalAccessPolicies showing CA-Block-Disallowed-Countries and authenticationDetails confirming Password succeeded: true. AuditVane surfaces AV-006 instantly; IR resets the password that night before the attacker switches to a domestic residential proxy.',
    fieldTable: [
      ['status.errorCode = 53003', 'Explicit Conditional Access policy block', 'Inspect auth details to confirm password validity'],
      ['appliedConditionalAccessPolicies[]', 'Exact policy name enforcing Block', 'Names geo-block, legacy block, or risk rule'],
      ['authenticationDetails[]', 'Step-by-step password/token result', 'Proves whether Password succeeded pre-block'],
      ['ipAddress / location', 'Country and ASN triggering Block', 'Check if attacker used VPN or geo-blocked VPS'],
      ['clientAppUsed', 'Protocol carrying blocked attempt', 'IMAP4/SMTP/ActiveSync triggers legacy CA blocks'],
      ['riskLevelDuringSignIn', 'Identity Protection severity score', 'Medium/High confirms hostile sign-in risk']
    ],
    comparisonTitle: 'Decoding Common AADSTS53003 Block Policy Types',
    comparisonHeaders: ['Blocking Policy Type', 'Password Status Check', 'Recommended SOC Action'],
    comparisonRows: [
      ['Geo / Named Location Block', 'Usually VALID — inspect authenticationDetails', 'Reset password; verify employee not traveling'],
      ['Block High-Risk Sign-In / User', 'VALID or stolen token', 'Critical IR: reset pwd + revoke sessions + audit'],
      ['Block Legacy Authentication', 'Check authenticationDetails (may be pre- or post-auth)', 'Reset if valid password; audit AV-002 hits'],
      ['Block Device Platform (e.g., Linux)', 'Usually VALID — attacker used Linux VM', 'Reset password; sweep for Windows UA bypass']
    ],
    jsonTitle: 'Entra ID AADSTS53003 Geo-Blocked Valid Password JSON',
    jsonSample: '{\n  "id": "signin-53003-j30",\n  "createdDateTime": "2026-12-11T23:04:19Z",\n  "userPrincipalName": "accounts.payable@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "198.51.100.212",\n  "conditionalAccessStatus": "failure",\n  "riskLevelDuringSignIn": "high",\n  "authenticationDetails": [\n    { "authenticationMethod": "Password", "succeeded": true, "authenticationStepResultDetail": "Correct password" }\n  ],\n  "appliedConditionalAccessPolicies": [\n    { "displayName": "CA-Block-Disallowed-Countries", "result": "failure", "enforcedGrantControls": ["Block"] }\n  ],\n  "status": {\n    "errorCode": 53003,\n    "failureReason": "Access has been blocked by Conditional Access policies. The access policy does not allow token issuance."\n  }\n}',
    jsonWalkthrough: [
      'A geo-block works—but because Password shows succeeded: true, the adversary simply needs a domestic proxy IP unless SOC rotates accounts.payable’s password immediately.'
    ],
    commandTitle: 'KQL Hunt Isolating Valid-Password AADSTS53003 Events',
    commandSample: '// Catch AADSTS53003 where authenticationDetails proves the password actually matched\nSigninLogs\n| where TimeGenerated > ago(7d) and ResultType == "53003"\n| mv-expand Step=parse_json(AuthenticationDetails)\n| where Step.authenticationMethod == "Password" and Step.succeeded == true\n| project TimeGenerated, UserPrincipalName, IPAddress, Country=LocationDetails.countryOrRegion, RiskLevelDuringSignIn, AppDisplayName\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Valid-Password 53003 Alert',
    commandOutputSample: 'TimeGenerated        UserPrincipalName                     IPAddress       Country RiskLevel\n-------------        -----------------                     ---------       ------- ---------\n2026-12-11T23:04:19Z accounts.payable@contoso-demo.invalid 198.51.100.212  RU      high',
    triageSteps: [
      'Drop Entra Sign-In JSON exports into AuditVane and review AV-006 detections for 53003.',
      'Inspect authenticationDetails inside Event Inspector to verify whether Password succeeded before CA fired.',
      'Verify with HR/travel records whether the employee was legitimately overseas or using a personal VPN.',
      'Reset passwords immediately and revoke refresh tokens for any confirmed unauthorized valid-password 53003.'
    ],
    verificationChecklist: [
      'Verified password reset completed for every valid-password external 53003 event.',
      'Confirmed attacker did not retry immediately afterward from a domestic residential proxy IP.',
      'Checked secondary SaaS apps relying on the same corporate credential.'
    ],
    pitfalls: [
      'Geo-blocking alone stops unsophisticated scanners only; threat actors trivially pivot through domestic residential proxies the moment a foreign IP hits 53003.',
      'Never dismiss 53003 on high-privilege accounts as "blocked anyway"—investigate how the credential leaked.'
    ],
    faqs: [
      { q: 'Does AADSTS53003 mean the user’s password was correct?', a: 'Often yes—always check authenticationDetails[] in raw JSON to verify whether Password succeeded before Conditional Access issued the block.' },
      { q: 'Why do attackers retry from a new IP after hitting 53003?', a: 'If they recognize a country/geo block, they route the verified valid password through a domestic residential proxy or AiTM server matching the company’s region.' },
      { q: 'What variants sit alongside AADSTS53003?', a: 'AADSTS530032 flags security-policy/resource-tenant blocks, 530034 flags risky delegated admins, and 530035 flags Security Defaults blocks.' }
    ],
    relatedSlugs: [
      'aadsts50131-conditional-access-error-entra',
      'aadsts530032-security-policy-block-entra-logs',
      'conditional-access-status-failure-success-notapplied-forensic-guide'
    ]
  },
  {
    slug: 'aadsts530032-security-policy-block-entra-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'AADSTS530032 Security Policy Block Guide',
    title: 'AADSTS530032 Walkthrough: Resource Tenant Security Policy Blocks in Entra',
    description: 'Analyze AADSTS530032 security policy blocks in Entra ID sign-in logs covering risky B2B guests, Identity Protection policies, and cross-tenant denials.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS530032 security policy block',
    mitreId: 'T1078',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-14',
    directAnswer: 'AADSTS530032 (BlockedByConditionalAccessOnSecurityPolicy) indicates a tenant security policy—commonly Identity Protection risk-based controls or resource-tenant access restrictions—explicitly blocked the sign-in request. It frequently impacts risky B2B guest users or cross-tenant sessions flagged as high risk, signaling potential partner compromise or stolen external credentials colliding with your defenses.',
    intro: [
      'Many organizations configure Conditional Access to protect not only workforce employees but also external B2B guests entering shared Teams channels and SharePoint libraries. When a security policy—especially a risk-based rule evaluated at the resource tenant—denies access, Microsoft Entra ID records status.errorCode 530032.',
      'Compared to the general 53003 code, AADSTS530032 carries sharper risk signal: it frequently tells SOC teams that Microsoft’s security policy engine actively classified the incoming user, external partner, or session context as unacceptable.'
    ],
    deepDive: [
      'In cross-tenant scenarios, remember that Identity Protection evaluates risk in the guest’s home tenant AND inside your resource tenant independently. A guest suddenly triggering AADSTS530032 while opening your SharePoint files might have just been compromised at their own company—putting your shared vendor communications at BEC risk.',
      'Inspect riskLevelDuringSignIn, homeTenantId, and crossTenantAccessType together to isolate whether internal policy tuning or partner incident outreach is needed.'
    ],
    scenario: 'At 13:47 UTC, an external auditor guest (auditor_ext.invalid#EXT#@contoso-demo.invalid) emits three AADSTS530032 blocks against a financial-close SharePoint site from 203.0.113.199 with riskLevelDuringSignIn = high. AuditVane flags AV-006 and highlights the foreign IP jump versus the auditor’s normal office egress. IR disables the guest temporarily and notifies the audit firm’s security desk of a likely compromised account.',
    fieldTable: [
      ['status.errorCode = 530032', 'Security policy blocked sign-in request', 'Often signals high-risk user or guest block'],
      ['userType = Guest', 'External B2B identity classification', 'Highlights partner-compromise spillover risk'],
      ['homeTenantId', 'Partner Entra tenant GUID', 'Identifies exact external organization to notify'],
      ['crossTenantAccessType', 'b2bCollaboration / b2bDirectConnect', 'Shows how external identity reached resource'],
      ['riskLevelDuringSignIn', 'Real-time risk classification', 'High/Medium confirms active risk policy hit'],
      ['appDisplayName', 'Protected resource defended by policy', 'SharePoint, Teams, or Azure resource targets']
    ],
    comparisonTitle: 'AADSTS530032 Internal User vs. B2B Guest Escalation',
    comparisonHeaders: ['Factor', 'Internal Member Trigger', 'External B2B Guest Trigger'],
    comparisonRows: [
      ['Risk Source', 'Member risky sign-in / compromised password', 'Partner user compromised in home tenant'],
      ['Remediation Control', 'Full internal password reset + session revoke', 'Suspend guest + notify partner security team'],
      ['Secondary Risk', 'Internal inbox rules & OAuth grants', 'Poisoned vendor invoice replies / SharePoint leaks'],
      ['Follow-Up Audit', 'Entra Audits + Purview UAL full user sweep', 'Shared SharePoint site downloads (AV-010)']
    ],
    jsonTitle: 'Entra ID AADSTS530032 Security Policy Block JSON',
    jsonSample: '{\n  "id": "signin-530032-k31",\n  "createdDateTime": "2026-12-11T13:47:20Z",\n  "userPrincipalName": "auditor_ext.invalid#EXT#@contoso-demo.invalid",\n  "userType": "Guest",\n  "homeTenantId": "33333333-4444-5555-6666-777777777777",\n  "crossTenantAccessType": "b2bCollaboration",\n  "appDisplayName": "Office 365 SharePoint Online",\n  "ipAddress": "203.0.113.199",\n  "conditionalAccessStatus": "failure",\n  "riskLevelDuringSignIn": "high",\n  "status": {\n    "errorCode": 530032,\n    "failureReason": "You cannot access this right now. Your sign-in was successful but does not meet the criteria to access this resource."\n  }\n}',
    jsonWalkthrough: [
      'Notice the critical phrase "Your sign-in was successful" inside failureReason: authentication passed in the guest’s home tenant, and only your resource-tenant security policy prevented entry.'
    ],
    commandTitle: 'KQL Hunt for High-Risk B2B AADSTS530032 Blocks',
    commandSample: '// Track risky external tenants hitting AADSTS530032 security-policy blocks\nSigninLogs\n| where TimeGenerated > ago(14d) and ResultType == "530032"\n| summarize Blocks=count(), Users=make_set(UserPrincipalName, 5), IPs=make_set(IPAddress, 5) by HomeTenantId, UserType, AppDisplayName\n| order by Blocks desc',
    commandOutputTitle: 'Sample KQL Partner-Risk 530032 Queue',
    commandOutputSample: 'HomeTenantId                         UserType AppDisplayName                 Blocks Users\n------------                         -------- --------------                 ------ -----\n33333333-4444-5555-6666-777777777777 Guest    Office 365 SharePoint Online   3      ["auditor_ext.invalid#EXT@..."]',
    triageSteps: [
      'Load Entra Sign-In JSON exports into AuditVane and filter for errorCode 530032.',
      'Check userType and homeTenantId to differentiate internal staff from external partner guests.',
      'For risky internal users, execute immediate password reset, session revocation, and Risky User remediation.',
      'For risky guests, suspend guest access temporarily, review SharePoint downloads (AV-010), and alert the partner organization.'
    ],
    verificationChecklist: [
      'Confirmed internal members triggering 530032 completed password reset and token revocation.',
      'Audited shared SharePoint folders accessed by blocked guests over the prior 14 days.',
      'Alerted external partner SOC when anomalous foreign IPs hit their guest identity.'
    ],
    pitfalls: [
      'Never dismiss a guest 530032 simply because your tenant was protected—vendor email compromise frequently turns into invoice-diversion BEC targeting your AP team.',
      'Check Cross-Tenant Access inbound policies before assuming a blocked guest failed purely due to malicious risk.'
    ],
    faqs: [
      { q: 'What does "Your sign-in was successful" mean inside AADSTS530032?', a: 'Primary authentication succeeded (often in the user’s home tenant), and your resource tenant’s security policy then blocked token issuance.' },
      { q: 'Why does AADSTS530032 appear frequently with B2B guests?', a: 'Resource-tenant risk and Conditional Access security policies evaluate incoming external identities, blocking risky guests whose accounts show compromise indicators.' },
      { q: 'How should I respond to a partner guest hitting 530032 repeatedly?', a: 'Disable or restrict the guest object temporarily, audit any prior SharePoint downloads, and notify the partner’s IT security contact to verify their account status.' }
    ],
    relatedSlugs: [
      'aadsts53003-conditional-access-block-triage',
      'crosstenantaccesstype-b2b-sign-in-forensics',
      'aadsts50158-external-security-challenge-entra'
    ]
  },
  {
    slug: 'aadsts530034-delegated-admin-ca-block-logs',
    layoutVariant: 'hunting',
    seoTitle: 'AADSTS530034 Delegated Admin Block Guide',
    title: 'AADSTS530034 Hunting: Risky Delegated Admin (GDAP/MSP) Blocks in Entra Logs',
    description: 'Hunt AADSTS530034 delegated admin Conditional Access blocks in Entra ID logs to detect compromised MSP partner accounts targeting customer tenants.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS530034 delegated admin block',
    mitreId: 'T1199',
    relatedRules: ['AV-006', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-15',
    directAnswer: 'AADSTS530034 (DelegatedAdminBlockedDueToSuspiciousActivity) indicates a partner or MSP delegated administrator (GDAP/DAP) was blocked from accessing a customer tenant because their account showed suspicious activity or risk in their home tenant. In DFIR, treat every single AADSTS530034 event as an urgent supply-chain alert indicating potential MSP compromise threatening privileged tenant administration.',
    intro: [
      'Managed Service Providers (MSPs) and Cloud Solution Providers (CSPs) administer dozens of downstream customer Microsoft 365 tenants via delegated administrator relationships (GDAP). If a single MSP technician falls victim to AiTM phishing, attackers gain potential blast radius across every customer tenant connected to that partner.',
      'When Microsoft Entra Identity Protection detects suspicious activity on a delegated admin account in their home tenant, it intervenes inside the customer tenant with status.errorCode 530034—blocking cross-tenant admin sign-in and throwing a rare, ultra-high-signal supply-chain warning.'
    ],
    deepDive: [
      'Never dismiss AADSTS530034 as "Microsoft blocked it, we are fine." Immediately verify whether the same homeTenantId or partner UPN succeeded (errorCode 0) earlier that day—especially checking Directory Audits for role escalations (AV-011), MFA changes (AV-004), new break-glass accounts, or outbound transport rules (AV-008).',
      'Transitioning legacy DAP relationships to time-bound, least-privilege Granular Delegated Admin Privileges (GDAP) sharply limits what any single compromised partner account can touch.'
    ],
    scenario: 'At 09:16 UTC, an MSP partner technician (msp.tech@partner-demo.invalid) hits AADSTS530034 entering the customer’s Azure Portal from 192.0.2.250. Because AADSTS530034 is ultra-rare, the customer SOC pivots immediately inside AuditVane across Directory Audits and discovers no prior role edits—then temporarily suspends the partner’s GDAP relationship while calling the MSP CISO to confirm an active AiTM incident.',
    fieldTable: [
      ['status.errorCode = 530034', 'Risky delegated admin blocked cross-tenant', 'Rare supply-chain alert — escalate immediately'],
      ['homeTenantId', 'Partner / MSP tenant GUID', 'Pinpoints which external MSP suffered compromise'],
      ['crossTenantAccessType', 'delegatedAdmin context', 'Distinguishes MSP admin from regular B2B guest'],
      ['appDisplayName', 'Privileged portal targeted', 'Azure Portal, Entra Admin, Exchange Admin'],
      ['ipAddress / ASN', 'Network executing delegated admin hop', 'Hosting/proxy IP corroborates partner breach'],
      ['riskLevelDuringSignIn', 'Risk score propagated into customer tenant', 'High risk confirms home-tenant detection']
    ],
    comparisonTitle: 'Regular Guest Risk (530032) vs. Delegated Admin Alert (530034)',
    comparisonHeaders: ['Dimension', 'AADSTS530032 (Guest)', 'AADSTS530034 (Delegated Admin)'],
    comparisonRows: [
      ['Privilege Level', 'Standard B2B SharePoint/Teams collaborator', 'Cross-tenant MSP/CSP administrator privileges'],
      ['Incident Severity', 'Medium–High (data/BEC exposure)', 'Critical (full tenant supply-chain risk)'],
      ['Immediate Audit Target', 'SharePoint downloads & shared mailboxes', 'Role changes (AV-011), OAuth apps (AV-005), mail rules'],
      ['Containment Lever', 'Disable single B2B guest object', 'Review/revoke partner GDAP relationship temporarily']
    ],
    jsonTitle: 'Entra ID AADSTS530034 Delegated Admin Block JSON',
    jsonSample: '{\n  "id": "signin-530034-l32",\n  "createdDateTime": "2026-12-12T09:16:04Z",\n  "userPrincipalName": "msp.tech_partner-demo.invalid#EXT#@contoso-demo.invalid",\n  "homeTenantId": "44444444-5555-6666-7777-888888888888",\n  "crossTenantAccessType": "delegatedAdmin",\n  "appDisplayName": "Microsoft Azure Portal",\n  "ipAddress": "192.0.2.250",\n  "conditionalAccessStatus": "failure",\n  "riskLevelDuringSignIn": "high",\n  "status": {\n    "errorCode": 530034,\n    "failureReason": "Delegated admin blocked due to suspicious activity in home tenant."\n  }\n}',
    jsonWalkthrough: [
      'Seeing delegatedAdmin blocked by 530034 against Microsoft Azure Portal warrants immediate phone verification with the partner MSP’s security leadership.'
    ],
    commandTitle: 'KQL Alert & Prior-Activity Sweep for AADSTS530034',
    commandSample: '// Alert on ANY AADSTS530034 and list recent actions by the same partner tenant\nlet BadMSP = SigninLogs | where TimeGenerated > ago(7d) and ResultType == "530034" | distinct HomeTenantId;\nSigninLogs | where TimeGenerated > ago(14d) and HomeTenantId in (BadMSP)\n| project TimeGenerated, UserPrincipalName, ResultType, IPAddress, AppDisplayName, CrossTenantAccessType\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL MSP Blast-Radius Sweep',
    commandOutputSample: 'TimeGenerated        UserPrincipalName                  ResultType IPAddress     AppDisplayName\n-------------        -----------------                  ---------- ---------     --------------\n2026-12-12T09:16:04Z msp.tech_partner-demo.invalid...   530034     192.0.2.250   Microsoft Azure Portal',
    triageSteps: [
      'Treat any single AADSTS530034 as a Priority-1 supply-chain incident and alert security leadership.',
      'Load Entra Sign-In and Directory Audit JSONs into AuditVane to inspect all prior actions from that partner homeTenantId.',
      'Check AuditLogs specifically for AV-011 role additions, AV-005 OAuth app credentials, and AV-008 transport rules.',
      'Contact the MSP via out-of-band phone channel and pause GDAP privileges until partner IR closes cleanly.'
    ],
    verificationChecklist: [
      'Audited 30 days of customer Directory Audits for unauthorized partner actions.',
      'Confirmed MSP resolved home-tenant compromise and rotated admin sessions.',
      'Verified legacy DAP is disabled and GDAP uses least-privilege, time-bound roles.'
    ],
    pitfalls: [
      'Do not notify the compromised MSP technician by emailing their potentially hijacked mailbox—use an out-of-band verified emergency contact phone number.',
      'Avoid ignoring AADSTS530034 after a single hit assuming it was a false positive travel alert; verify directly with the MSP SOC.'
    ],
    faqs: [
      { q: 'What triggers AADSTS530034 inside a customer tenant?', a: 'Microsoft blocks a delegated partner administrator whenever Identity Protection flags suspicious activity or compromise risk on that admin account in the MSP’s home tenant.' },
      { q: 'Should AADSTS530034 alert immediately with zero threshold?', a: 'Yes—it is rare in normal operations and signals a potentially compromised MSP holding cross-tenant admin privileges.' },
      { q: 'How do GDAP relationships reduce 530034 blast radius?', a: 'GDAP replaces broad Global Admin legacy DAP grants with scoped, expiring roles so a compromised partner technician has minimal access.' }
    ],
    relatedSlugs: [
      'aadsts530032-security-policy-block-entra-logs',
      'crosstenantaccesstype-b2b-sign-in-forensics',
      'aadsts50158-external-security-challenge-entra'
    ]
  },
  {
    slug: 'aadsts530035-security-defaults-block-hunting',
    layoutVariant: 'playbook',
    seoTitle: 'AADSTS530035 Security Defaults Log Guide',
    title: 'AADSTS530035 Forensics: Hunting Security Defaults Blocks in Entra ID Logs',
    description: 'Interpret AADSTS530035 Security Defaults blocks in Entra ID sign-in logs to catch legacy protocol sprays targeting baseline SMB and subsidiary tenants.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS530035 security defaults',
    mitreId: 'T1110',
    relatedRules: ['AV-002', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-15',
    directAnswer: 'AADSTS530035 (BlockedBySecurityDefaults) indicates Microsoft Entra ID Security Defaults blocked a sign-in—most commonly because a caller attempted legacy authentication (IMAP4, POP3, SMTP, ActiveSync) or an unsupported client protocol. In threat hunting, spikes reveal credential sprays targeting older protocols on SMB or newly acquired subsidiary tenants that lack custom Conditional Access policies.',
    intro: [
      'Small organizations, non-profits, and newly acquired subsidiary tenants without Entra ID P1/P2 licenses rely on Microsoft’s free Security Defaults baseline to enforce MFA and disable legacy authentication. Whenever a legacy mail client or spray tool hits those tenants, Entra emits status.errorCode 530035.',
      'During incident response, AADSTS530035 highlights legacy-protocol exposure immediately. Even when Security Defaults blocks the request, analysts must verify whether the caller passed a valid password before hitting the protocol block and ensure no administrator temporarily disabled Security Defaults to fix a printer or scanner.'
    ],
    deepDive: [
      'Check authenticationDetails[] and clientAppUsed on every 530035 cluster. Attackers running IMAP/POP/SMTP password-spray lists blast thousands of tenants hoping to catch legacy protocols enabled; where Security Defaults holds firm, logs fill with 530035 across IMAP4, Authenticated SMTP, and Other clients.',
      'When migrating a tenant from Security Defaults to custom Conditional Access, make sure explicit "Block Legacy Authentication" policies go live FIRST so disabling Security Defaults creates zero unguarded gap.'
    ],
    scenario: 'A newly acquired 40-person subsidiary running Security Defaults logs 86 AADSTS530035 events over three hours from 203.0.113.78 using IMAP4 across 30 staff emails. Importing the Entra JSON into AuditVane surfaces AV-002 and AV-006 together. Inspecting authenticationDetails confirms one account (ops.lead@contoso-demo.invalid) actually presented a valid password before 530035 blocked IMAP—triggering an immediate password reset.',
    fieldTable: [
      ['status.errorCode = 530035', 'Blocked by Entra Security Defaults', 'Legacy protocol or baseline restriction triggered'],
      ['clientAppUsed', 'IMAP4, POP3, SMTP, ActiveSync, Other', 'AuditVane AV-002 flags legacy protocol traffic'],
      ['authenticationDetails[]', 'Password check outcome before block', 'Confirms if caller knew valid password'],
      ['ipAddress / ASN', 'Network executing legacy spray', 'External VPS spraying multiple users = hostile'],
      ['userAgent', 'Mail client or script signature', 'Identifies spray tool vs old printer/scanner'],
      ['appDisplayName', 'Exchange Online / SharePoint target', 'Shows workload targeted by legacy client']
    ],
    comparisonTitle: 'Old Office Printer vs. Legacy Auth Password Spray (AADSTS530035)',
    comparisonHeaders: ['Characteristic', 'Misconfigured Printer / App', 'Legacy Protocol Password Spray'],
    comparisonRows: [
      ['Source IP', 'Corporate branch static egress IP', 'External VPS or rotating residential proxy'],
      ['Target Accounts', '1 dedicated mailbox (e.g., scanner@)', 'Dozens of employee mailboxes sequentially'],
      ['Protocol', 'Authenticated SMTP on single device', 'IMAP4, POP3, ActiveSync across many users'],
      ['Resolution', 'Migrate to OAuth / SMTP relay connector', 'Reset any valid-password hits; keep SD/CA enforced']
    ],
    jsonTitle: 'Entra ID AADSTS530035 Security Defaults Block JSON',
    jsonSample: '{\n  "id": "signin-530035-m33",\n  "createdDateTime": "2026-12-12T05:14:22Z",\n  "userPrincipalName": "ops.lead@contoso-demo.invalid",\n  "appDisplayName": "Office 365 Exchange Online",\n  "ipAddress": "203.0.113.78",\n  "clientAppUsed": "IMAP4",\n  "conditionalAccessStatus": "failure",\n  "riskLevelDuringSignIn": "medium",\n  "authenticationDetails": [\n    { "authenticationMethod": "Password", "succeeded": true, "authenticationStepResultDetail": "Correct password" }\n  ],\n  "status": {\n    "errorCode": 530035,\n    "failureReason": "Blocked by Security Defaults."\n  }\n}',
    jsonWalkthrough: [
      'Security Defaults prevented IMAP4 mailbox access, yet authenticationDetails reveals Password succeeded: true—proving ops.lead’s password must be rotated immediately.'
    ],
    commandTitle: 'KQL Query Flagging Valid-Password Hits Under AADSTS530035',
    commandSample: '// Catch legacy-protocol attempts blocked by Security Defaults where password matched\nSigninLogs\n| where TimeGenerated > ago(14d) and ResultType == "530035"\n| summarize Hits=count(), DistinctUsers=dcount(UserPrincipalName), Protocols=make_set(ClientAppUsed, 6) by IPAddress\n| order by DistinctUsers desc, Hits desc',
    commandOutputTitle: 'Sample KQL Legacy-Spray 530035 Summary',
    commandOutputSample: 'IPAddress      Hits DistinctUsers Protocols\n---------      ---- ------------- ---------\n203.0.113.78   86   30            ["IMAP4","Authenticated SMTP"]',
    triageSteps: [
      'Load Entra Sign-In JSON exports into AuditVane and correlate AV-002 legacy-auth findings with errorCode 530035.',
      'Separate single internal static-IP devices (scanners/printers) from external multi-user spray IPs.',
      'Inspect authenticationDetails[] for any Password succeeded: true hit and reset those passwords immediately.',
      'Verify Security Defaults remains enabled—never disable it just to accommodate legacy scripts.'
    ],
    verificationChecklist: [
      'Confirmed Security Defaults remained active (or replaced by equivalent Conditional Access policies).',
      'Rotated passwords for every account showing valid password inside 530035 events.',
      'Migrated internal SMTP scanners to modern OAuth or IP-authenticated relay.'
    ],
    pitfalls: [
      'Disabling Security Defaults tenant-wide to fix one legacy scanner immediately exposes every employee mailbox to single-factor password sprays.',
      'Note that Security Defaults enforces fewer contextual controls than Entra P1/P2 Conditional Access (no risk-based blocks or FIDO2-only Authentication Strengths).'
    ],
    faqs: [
      { q: 'Why does a tenant see AADSTS530035 instead of AADSTS53003?', a: '530035 specifically indicates Microsoft’s free Security Defaults baseline enforced the block (typically legacy auth), whereas 53003 reflects custom Conditional Access policies.' },
      { q: 'Does AADSTS530035 guarantee legacy-auth credentials were wrong?', a: 'No—check authenticationDetails[] in raw JSON to verify whether the password check passed before Security Defaults halted the legacy client.' },
      { q: 'Can you run Security Defaults and Conditional Access simultaneously?', a: 'No—enabling custom Conditional Access requires turning off Security Defaults, so replicate MFA and Block Legacy Auth rules before switching.' }
    ],
    relatedSlugs: [
      'aadsts53003-conditional-access-block-triage',
      'ropc-resource-owner-password-grant-hunting',
      'aadsts50126-invalid-credentials-spray-hunting'
    ]
  },
  {
    slug: 'aadsts65001-oauth-consent-missing-entra-logs',
    layoutVariant: 'reference',
    seoTitle: 'AADSTS65001 OAuth Consent Missing Guide',
    title: 'AADSTS65001 Reference: Missing OAuth Consent Errors in Entra ID Logs',
    description: 'Analyze AADSTS65001 missing OAuth consent errors in Entra ID logs to spot blocked illicit consent phishing apps and unauthorized API permission grabs.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS65001 OAuth consent',
    mitreId: 'T1528',
    relatedRules: ['AV-005', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-16',
    directAnswer: 'AADSTS65001 (ConsentRequired) indicates a user or administrator has not granted permission consent to the requested OAuth application scopes. In threat hunting, spikes of AADSTS65001 targeting unfamiliar multi-tenant apps reveal active illicit consent phishing campaigns—where Entra’s user-consent restrictions successfully halted attackers trying to harvest Mail.Read or Files.ReadWrite access.',
    intro: [
      'Disabling unrestricted user consent to unverified third-party OAuth apps is one of the highest-impact defenses in Microsoft 365. Whenever an employee clicks a phishing lure asking them to authorize an external "PDF Viewer" or "Voicemail Sync" app—and policy blocks consent—Entra records status.errorCode 65001.',
      'For SOC analysts, AADSTS65001 is a golden early-warning indicator for illicit consent phishing (sometimes called consent grants or app-phishing). Tracking which users hit 65001 exposes exactly who clicked the malicious link, what appId attempted access, and whether an admin later approved a competing request.'
    ],
    deepDive: [
      'Pair AADSTS65001 in Sign-In logs directly against Entra Directory AuditLogs (Consent to application, Add OAuth2PermissionGrant). Seeing repeated 65001 errors from multiple departments against the same unfamiliar multi-tenant appId within a single afternoon confirms an active phishing blast—even when zero tokens were issued.',
      'Also watch for attackers pivoting from blocked 65001 user-consent apps toward AiTM reverse proxies or Device Code phishing once they realize the tenant locks down third-party OAuth.'
    ],
    scenario: 'Within 20 minutes, 11 employees hit AADSTS65001 for an unverified external app named "Secure Doc Share v2" (appId 55555555-6666-7777-8888-999999999999). Loading Sign-In and Audit JSONs into AuditVane surfaces AV-005 context and confirms admin consent workflow prevented unauthorized grants. SOC immediately purges the lure emails and blocks the offending publisher appId.',
    fieldTable: [
      ['status.errorCode = 65001', 'App lacks user or admin OAuth consent', 'Blocked app-phish or pending legitimate app'],
      ['appDisplayName / appId', 'External application requesting scopes', 'Unverified multi-tenant app across many users = phish'],
      ['resourceDisplayName', 'Target API (Microsoft Graph, Exchange)', 'Graph/Exchange targets signal mailbox exfil goal'],
      ['ipAddress / ASN', 'Caller clicking/invoking consent screen', 'Employee office IPs clicking phish email link'],
      ['clientAppUsed', 'Browser vs desktop OAuth redirect', 'Tracks front-channel phishing links'],
      ['AuditLogs follow-up', 'Add OAuth2PermissionGrant check', 'Confirms whether an admin accidentally approved']
    ],
    comparisonTitle: 'Pending Legitimate App Request vs. Consent Phishing Wave (AADSTS65001)',
    comparisonHeaders: ['Signal', 'Authorized App Evaluation', 'Illicit Consent Phishing'],
    comparisonRows: [
      ['Publisher Status', 'Verified known SaaS vendor', 'Unverified generic name ("DocViewer", "MailSync")'],
      ['Affected Users', '1–2 users requesting work tool', 'Burst of 5+ unrelated users hitting same appId'],
      ['Requested Context', 'Accompanied by IT procurement ticket', 'Linked from inbound phishing email / Teams lure'],
      ['SOC Action', 'Route through Admin Consent Workflow', 'Block appId tenant-wide & purge lure messages']
    ],
    jsonTitle: 'Entra ID AADSTS65001 Missing OAuth Consent JSON',
    jsonSample: '{\n  "id": "signin-65001-n34",\n  "createdDateTime": "2026-12-13T10:08:55Z",\n  "userPrincipalName": "hr.coord@contoso-demo.invalid",\n  "appDisplayName": "Secure Doc Share v2",\n  "appId": "55555555-6666-7777-8888-999999999999",\n  "resourceDisplayName": "Microsoft Graph",\n  "ipAddress": "192.0.2.40",\n  "conditionalAccessStatus": "notApplied",\n  "status": {\n    "errorCode": 65001,\n    "failureReason": "The user or administrator has not consented to use the application with ID 55555555-6666-7777-8888-999999999999."\n  }\n}',
    jsonWalkthrough: [
      'Eleven employees hitting 65001 for the same unverified appId requesting Microsoft Graph access proves a live consent-phishing wave ran into your tenant’s consent restrictions.'
    ],
    commandTitle: 'KQL Hunt for Active Multi-User OAuth Phishing (AADSTS65001)',
    commandSample: '// Group missing-consent errors by external appId to catch phishing waves\nSigninLogs\n| where TimeGenerated > ago(7d) and ResultType == "65001"\n| summarize Users=dcount(UserPrincipalName), Hits=count(), SampleUsers=make_set(UserPrincipalName, 6) by AppDisplayName, AppId, ResourceDisplayName\n| where Users >= 3\n| order by Users desc',
    commandOutputTitle: 'Sample KQL Multi-User 65001 Detection',
    commandOutputSample: 'AppDisplayName       AppId                                ResourceDisplayName Users Hits\n--------------       -----                                ------------------- ----- ----\nSecure Doc Share v2  55555555-6666-7777-8888-999999999999 Microsoft Graph     11    14',
    triageSteps: [
      'Load Entra Sign-In and Audit JSON files into AuditVane to correlate 65001 blocks with any AV-005 OAuth grant.',
      'Investigate the email or Teams message that redirected employees to the offending appId.',
      'Check Directory Audits to confirm zero admins clicked Approve on the matching Admin Consent Request.',
      'Keep user consent restricted to verified publishers with low-impact scopes only.'
    ],
    verificationChecklist: [
      'Confirmed zero Add OAuth2PermissionGrant events succeeded for the flagged appId.',
      'Purged the inbound lure email across all employee mailboxes.',
      'Verified Admin Consent Workflow reviewers are trained to reject unfamiliar apps.'
    ],
    pitfalls: [
      'Enabling Admin Consent Workflow stops instant user grants—but fatigued admins blindly approving requests still turn blocked 65001 attempts into full breaches.',
      'Remember that 65001 can also fire on legitimate enterprise apps whose Service Principal was updated with new Graph scopes requiring fresh admin consent.'
    ],
    faqs: [
      { q: 'Does AADSTS65001 mean the malicious app accessed mailbox data?', a: 'No—65001 blocks token issuance because consent has not been granted. Audit Directory Logs to confirm no subsequent grant succeeded.' },
      { q: 'How do I distinguish benign vs phishing 65001 bursts?', a: 'Check publisher verification status, app display name, how many unrelated staff hit it simultaneously, and whether an IT ticket exists.' },
      { q: 'What Entra setting stops illicit OAuth apps from passing 65001?', a: 'Set User Consent Settings to Do not allow user consent (or low-impact verified publishers only) and route approvals through Admin Consent Workflow.' }
    ],
    relatedSlugs: [
      'aadsts65004-user-declined-oauth-consent-logs',
      'aadsts70011-invalid-oauth-scope-abuse-hunting',
      'aadsts50105-user-not-assigned-app-entra-logs'
    ]
  },
  {
    slug: 'aadsts65004-user-declined-oauth-consent-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'AADSTS65004 User Declined Consent Guide',
    title: 'AADSTS65004 Walkthrough: Detecting Declined OAuth Consent Phishes in Entra',
    description: 'Track AADSTS65004 user-declined OAuth consent events in Entra ID logs to spot vigilant employees canceling malicious app-permission phishing prompts.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS65004 declined consent',
    mitreId: 'T1528',
    relatedRules: ['AV-005', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-16',
    directAnswer: 'AADSTS65004 (UserDeclinedConsent) occurs when a user clicks Cancel or denies requested permissions on an Entra ID OAuth consent screen. In incident response, AADSTS65004 is a priceless early-warning gift: one vigilant employee rejecting a suspicious app reveals the exact malicious appId—letting SOC hunt whether less cautious coworkers clicked Accept on the same phishing campaign.',
    intro: [
      'Even when an organization allows limited user consent—or before restrictive consent policies roll out completely—security-aware employees often pause at an unexpected "Permissions requested" screen and hit Cancel. When they do, Microsoft Entra ID writes status.errorCode 65004.',
      'Most teams ignore 65004 because the user aborted safely. In reality, one employee canceling a rogue PDF-viewer app often means ten colleagues received the exact same email—and some may have clicked Accept silently, producing errorCode 0 and AV-005 OAuth grants with zero alert.'
    ],
    deepDive: [
      'The optimal hunting pivot from AADSTS65004 is immediate appId expansion: take the appId from every unfamiliar 65004 event and search BOTH SigninLogs (for errorCode 0) AND AuditLogs (for Consent to application or Add OAuth2PermissionGrant) across the past 7 days.',
      'That single pivot routinely turns a harmless canceled prompt into a rapid same-day discovery of compromised peers before exfiltration starts.'
    ],
    scenario: 'At 11:28 UTC, a paralegal (para.02@contoso-demo.invalid) cancels an OAuth prompt for "InvoiceReader Pro" (appId 66666666-7777-8888-9999-000000000035), logging AADSTS65004. Pivoting on that appId inside AuditVane uncovers one coworker who clicked Accept 14 minutes earlier—triggering AV-005. IR revokes the grant immediately and blocks the app tenant-wide.',
    fieldTable: [
      ['status.errorCode = 65004', 'User explicitly declined OAuth consent', 'Signals user saw suspicious permission screen'],
      ['appId', 'Exact application ID rejected by user', 'Pivot immediately for errorCode 0 peer victims'],
      ['appDisplayName', 'Name displayed on consent prompt', 'Generic lure names point to consent phishing'],
      ['resourceDisplayName', 'API requested by app (e.g., Graph)', 'High-impact mail/file APIs elevate urgency'],
      ['ipAddress', 'Victim network when rejecting prompt', 'Corporate office IP clicking inbound phish link'],
      ['AuditLogs pivot', 'Consent to application match on appId', 'Finds peers who clicked Accept instead of Cancel']
    ],
    comparisonTitle: 'Immediate Pivot Outcomes After an Unfamiliar AADSTS65004',
    comparisonHeaders: ['Peer Audit Result (Same appId)', 'Meaning', 'Required Action'],
    comparisonRows: [
      ['Zero 0 / zero AuditLogs grants', 'Campaign caught before anyone consented', 'Purge email lure; reward reporting employee'],
      ['1+ Consent to application hits', 'Peer clicked Accept on same malicious app', 'Revoke OAuth2PermissionGrant; audit mailbox/files'],
      ['Repeated 65004 across company', 'Active multi-user phishing wave ongoing', 'Disable app enterprise-wide; restrict user consent'],
      ['Known SaaS vendor app', 'User canceled optional calendar/SSO connector', 'Close ticket after confirming vendor legitimacy']
    ],
    jsonTitle: 'Entra ID AADSTS65004 User Declined Consent JSON',
    jsonSample: '{\n  "id": "signin-65004-o35",\n  "createdDateTime": "2026-12-13T11:28:09Z",\n  "userPrincipalName": "para.02@contoso-demo.invalid",\n  "appDisplayName": "InvoiceReader Pro",\n  "appId": "66666666-7777-8888-9999-000000000035",\n  "resourceDisplayName": "Microsoft Graph",\n  "ipAddress": "192.0.2.72",\n  "conditionalAccessStatus": "notApplied",\n  "status": {\n    "errorCode": 65004,\n    "failureReason": "User declined to consent to access the app.",\n    "additionalDetails": "The user canceled the consent dialog before token issuance."\n  }\n}',
    jsonWalkthrough: [
      'Thank para.02 for rejecting InvoiceReader Pro—then immediately search every other employee against appId 66666666-7777-8888-9999-000000000035 to see who clicked Accept.'
    ],
    commandTitle: 'KQL Query Pivoting From 65004 Rejections to Accepted Peer Grants',
    commandSample: '// Take every appId rejected via 65004 and find peers who accepted it\nlet DeclinedApps = SigninLogs | where TimeGenerated > ago(7d) and ResultType == "65004" | distinct AppId;\nAuditLogs | where TimeGenerated > ago(7d) and OperationName has_any ("Consent to application", "Add OAuth2PermissionGrant")\n| mv-expand Target=TargetResources\n| extend GrantedApp=tostring(Target.id)\n| where GrantedApp in (DeclinedApps) or TargetResources has_any (DeclinedApps)\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources',
    commandOutputTitle: 'Sample KQL Accepted-Grant Discovery Note',
    commandOutputSample: 'TimeGenerated        OperationName            Actor                               AppDisplayName\n-------------        -------------            -----                               --------------\n2026-12-13T11:14:22Z Consent to application   clerk.05@contoso-demo.invalid       InvoiceReader Pro',
    triageSteps: [
      'Export both Entra Sign-In and Directory Audit JSONs and drop them together into AuditVane.',
      'Isolate unfamiliar appId values from AADSTS65004 and search for matching AV-005 OAuth grants or errorCode 0 hits.',
      'Revoke any accepted OAuth2PermissionGrant and delete the malicious service principal immediately.',
      'Collect the phishing email from the employee who clicked Cancel and purge matching messages tenant-wide.'
    ],
    verificationChecklist: [
      'Swept all tenant users for errorCode 0 and Consent to application matching the declined appId.',
      'Removed rogue enterprise application or disabled sign-in for it tenant-wide.',
      'Evaluated tightening user-consent rules to prevent future unverified grants.'
    ],
    pitfalls: [
      'In AuditLogs, the target resource ID reflects the Service Principal objectId rather than always matching appId—cross-check both displayName and Entra Enterprise Apps when pivoting.',
      'Do not close a declined-consent alert without checking coworkers who may have seen the exact same lure.'
    ],
    faqs: [
      { q: 'Why investigate AADSTS65004 if the user safely clicked Cancel?', a: 'Because phishing blasts target dozens of employees—one user clicking Cancel flags the malicious appId so you can catch coworkers who clicked Accept.' },
      { q: 'Does canceling consent also protect the user’s password?', a: 'No if the lure also included a fake login page; verify whether credentials were entered on a third-party domain prior to the consent screen.' },
      { q: 'How does AuditVane help investigate 65004?', a: 'Combining Sign-In JSON and AuditLogs JSON lets you spot AV-005 Consent to application events matching the rejected app name inside one unified timeline.' }
    ],
    relatedSlugs: [
      'aadsts65001-oauth-consent-missing-entra-logs',
      'aadsts50011-redirect-uri-mismatch-oauth-logs',
      'aadsts70011-invalid-oauth-scope-abuse-hunting'
    ]
  },
  {
    slug: 'aadsts700016-application-not-found-entra-logs',
    layoutVariant: 'hunting',
    seoTitle: 'AADSTS700016 App Not Found Log Hunting',
    title: 'AADSTS700016 Hunting: Application Not Found Errors in Entra ID Sign-In Logs',
    description: 'Hunt AADSTS700016 application-not-found logs in Entra ID to spot deleted rogue OAuth apps polling persistently, wrong tenant IDs, and misconfigured scripts.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS700016 application not found',
    mitreId: 'T1528',
    relatedRules: ['AV-005', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-17',
    directAnswer: 'AADSTS700016 (ApplicationIdentifierNotFound) indicates the calling client application ID (appId) does not exist inside the target Entra ID tenant—often because it was never provisioned, was pointed at the wrong tenant GUID, or was deleted. In DFIR, post-incident AADSTS700016 bursts verify a purged rogue app can no longer mint tokens while exposing remaining attacker infrastructure.',
    intro: [
      'While AADSTS500011 reports a missing target resource API, AADSTS700016 reports that the calling client application itself (client_id / appId) cannot be located inside the directory. Common operational triggers include CI/CD pipelines pointing at the wrong tenant ID or freshly created app registrations still propagating globally.',
      'During incident containment, however, AADSTS700016 acts as a live confirmation beacon: the moment defenders remove an attacker-registered backdoor app or malicious multi-tenant service principal, every automated script still trying to authenticate with that client ID crashes into 700016.'
    ],
    deepDive: [
      'Check AADServicePrincipalSignInLogs and AADNonInteractiveUserSignInLogs—not just interactive SigninLogs—when hunting 700016. Attackers running headless client-credentials daemons hit the service-principal stream relentlessly, exposing exact source IPs and User-Agents even after deletion.',
      'Also watch for spikes from an unfamiliar external appId attempting single-tenant logins across multiple tenant domains, reflecting automated scanning for exposed or misconfigured SaaS connectors.'
    ],
    scenario: 'Following cleanup of an unauthorized backup daemon registration, service-principal sign-in logs emit 18 AADSTS700016 errors over six hours from 198.51.100.132 using python-requests/2.32.3 targeting client_id 77777777-8888-9999-0000-111111111136. AuditVane flags AV-003 and confirms deletion severed the backdoor completely while capturing 198.51.100.132 as a campaign IOC.',
    fieldTable: [
      ['status.errorCode = 700016', 'Calling appId not found in directory', 'Confirms deleted app or wrong-tenant call'],
      ['appId / client_id', 'Missing calling application GUID', 'Cross-reference deleted AuditLogs app GUID'],
      ['ipAddress / ASN', 'Host executing failed client auth', 'External VPS identifies surviving attacker daemon'],
      ['userAgent', 'SDK or scripting client string', 'python-requests/axios reveals custom script'],
      ['isInteractive = false', 'Automated daemon / pipeline flow', 'Check service-principal log stream too'],
      ['resourceDisplayName', 'Target API missing client wanted', 'Microsoft Graph confirms desired target scope']
    ],
    comparisonTitle: 'Misconfigured Pipeline vs. Deleted Rogue App Poller (AADSTS700016)',
    comparisonHeaders: ['Indicator', 'Dev / Pipeline Tenant Typo', 'Removed Backdoor App Poller'],
    comparisonRows: [
      ['Origin IP', 'Known GitHub Actions / Azure DevOps / CI runner', 'Unfamiliar hosting VPS or foreign proxy IP'],
      ['AuditLogs History', 'No deletion event; brand-new app setup', 'Matches recent Delete application / SP action'],
      ['User-Agent', 'Official MSAL / Azure SDK / Az CLI', 'Custom python-requests, Go-http, or curl'],
      ['SOC Action', 'Verify tenantId config with dev team', 'Block/hunt IP across tenant for sibling apps']
    ],
    jsonTitle: 'Entra ID AADSTS700016 Application Not Found JSON',
    jsonSample: '{\n  "id": "signin-700016-p36",\n  "createdDateTime": "2026-12-14T08:41:09Z",\n  "appDisplayName": "",\n  "appId": "77777777-8888-9999-0000-111111111136",\n  "resourceDisplayName": "Microsoft Graph",\n  "ipAddress": "198.51.100.132",\n  "userAgent": "python-requests/2.32.3",\n  "isInteractive": false,\n  "status": {\n    "errorCode": 700016,\n    "failureReason": "Application with identifier 77777777-8888-9999-0000-111111111136 was not found in the directory."\n  }\n}',
    jsonWalkthrough: [
      'A blank appDisplayName coupled with python-requests/2.32.3 polling Graph after deletion confirms the attacker’s external script can no longer mint tokens.'
    ],
    commandTitle: 'KQL Hunt Checking Deleted App Pollers (AADSTS700016)',
    commandSample: '// Spot persistent non-interactive 700016 polling from external clients\nunion SigninLogs, AADNonInteractiveUserSignInLogs, AADServicePrincipalSignInLogs\n| where TimeGenerated > ago(7d) and ResultType == "700016"\n| summarize Polls=count(), IPs=make_set(IPAddress, 5), UAs=make_set(UserAgent, 4) by AppId, ResourceDisplayName\n| where Polls >= 5\n| order by Polls desc',
    commandOutputTitle: 'Sample KQL Deleted-App Poller Table',
    commandOutputSample: 'AppId                                ResourceDisplayName Polls IPs               UAs\n-----                                ------------------- ----- ---               ---\n77777777-8888-9999-0000-111111111136 Microsoft Graph     18    ["198.51.100.132"] ["python-requests/2.32.3"]',
    triageSteps: [
      'Check interactive, non-interactive, and service-principal logs inside AuditVane or Sentinel.',
      'Correlate the missing appId against Directory AuditLogs Delete application or Delete service principal entries.',
      'Pivot on the polling IP address across all active workloads to check for backup rogue apps.',
      'Confirm no attacker re-registered or consented a replacement app under a similar name.'
    ],
    verificationChecklist: [
      'Verified purged malicious appId cannot obtain tokens (confirmed via 700016 denials).',
      'Checked caller IP for any active errorCode 0 hits on sibling apps.',
      'Audited app-registration creation permissions for standard non-admin users.'
    ],
    pitfalls: [
      'Standard interactive SigninLogs often exclude service-principal 700016 errors; always inspect AADServicePrincipalSignInLogs during app-backdoor cleanup.',
      'Soft-deleted apps remain recoverable for 30 days—permanently purge malicious registrations if confirmed hostile.'
    ],
    faqs: [
      { q: 'What separates AADSTS700016 from AADSTS500011?', a: '700016 means the calling client application ID does not exist in the tenant; 500011 means the target resource/API principal does not exist.' },
      { q: 'Why do I see 700016 after blocking a malicious app?', a: 'Deleting the service principal causes any surviving external scripts or tokens referencing that appId to fail with 700016, confirming containment.' },
      { q: 'Can standard users trigger 700016 by registering apps?', a: 'Usually developers trigger 700016 via wrong tenant IDs or before admin consent creates a service principal for a multi-tenant app.' }
    ],
    relatedSlugs: [
      'aadsts500011-resource-principal-not-found',
      'aadsts7000215-invalid-client-secret-entra',
      'aadsts7000222-expired-client-secret-hunting'
    ]
  },
  {
    slug: 'aadsts7000215-invalid-client-secret-entra',
    layoutVariant: 'playbook',
    seoTitle: 'AADSTS7000215 Invalid Client Secret Guide',
    title: 'AADSTS7000215 Forensics: Invalid Client Secret Abuse & Service Principal Logs',
    description: 'Investigate AADSTS7000215 invalid client secret failures in Entra ID logs to spot credential guessing against service principals and secret-rotation breaks.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS7000215 invalid client secret',
    mitreId: 'T1110',
    relatedRules: ['AV-005', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-17',
    directAnswer: 'AADSTS7000215 (InvalidClientSecret) indicates a service principal or confidential OAuth app presented an invalid client secret value—commonly because someone pasted the Secret ID instead of the Secret Value, rotated a secret incompletely, or attempted unauthorized authentication using a revoked or leaked secret. Monitor external bursts to catch service-principal abuse.',
    intro: [
      'Developers frequently confuse Entra ID’s two secret fields—passing the Secret ID GUID instead of the actual Secret Value—triggering harmless AADSTS7000215 failures during setup. Yet inside AADServicePrincipalSignInLogs, AADSTS7000215 also exposes far sharper security events.',
      'Whenever an incident response team removes a leaked or attacker-added secret from an app registration, any adversary daemon still holding that old credential hits AADSTS7000215 immediately—proving secret revocation held while pinpointing the unauthorized caller IP.'
    ],
    deepDive: [
      'Differentiate AADSTS7000215 from AADSTS7000222: 7000215 means the secret string itself is wrong, deleted, or never matched, whereas 7000222 explicitly means the caller held a genuine secret whose expiration date passed.',
      'Combining AADSTS7000215 hits with AuditLogs (Add service principal credentials / Update application - Certificates and secrets) helps analysts reconstruct unauthorized persistence timelines across workload identities.'
    ],
    scenario: 'After rotating credentials on a high-privilege Graph backup app following a suspected GitHub secret leak, AADServicePrincipalSignInLogs continues logging 7000215 failures from 203.0.113.164 every 10 minutes with userAgent = python-requests/2.32.3 while the real backup server (192.0.2.15) signs in with errorCode 0. AuditVane flags AV-003 and AV-005 context—confirming secret rotation locked out the attacker holding the leaked key.',
    fieldTable: [
      ['status.errorCode = 7000215', 'Invalid or deleted client secret supplied', 'Confirms revocation held or wrong secret used'],
      ['appDisplayName / appId', 'Service principal targeted', 'High-privilege Graph apps warrant urgent review'],
      ['ipAddress / ASN', 'Caller presenting bad secret', 'External VPS vs production app server egress'],
      ['userAgent', 'Client HTTP library or SDK', 'python-requests/curl outside known host = threat'],
      ['servicePrincipalId', 'Workload identity object GUID', 'Links to AuditLogs credential rotation events'],
      ['resourceDisplayName', 'Target API requested by app', 'Microsoft Graph / Azure ARM elevates blast radius']
    ],
    comparisonTitle: 'Secret ID Typo vs. Revoked Leaked Secret Replay (AADSTS7000215)',
    comparisonHeaders: ['Factor', 'Developer Setup Mistake', 'Revoked Leaked Secret Abuse'],
    comparisonRows: [
      ['Caller IP', 'Known CI/CD runner or developer workstation', 'Unknown external VPS or cloud tenant'],
      ['App History', 'Brand-new registration with zero prior successes', 'Active prod app right after secret leak/rotation'],
      ['AuditLogs Correlation', 'Recent Add secret by dev engineer', 'Prior secret exposed or removed during IR'],
      ['Remediation', 'Copy Secret Value (not ID) to vault', 'Verify full rotation + check prior 0 activity']
    ],
    jsonTitle: 'Entra ID AADSTS7000215 Invalid Client Secret JSON',
    jsonSample: '{\n  "id": "sp-7000215-q37",\n  "createdDateTime": "2026-12-14T14:05:18Z",\n  "appDisplayName": "Enterprise-Graph-Backup",\n  "appId": "88888888-9999-0000-1111-222222222237",\n  "resourceDisplayName": "Microsoft Graph",\n  "ipAddress": "203.0.113.164",\n  "userAgent": "python-requests/2.32.3",\n  "status": {\n    "errorCode": 7000215,\n    "failureReason": "Invalid client secret provided. Ensure the secret being sent in the request is the client secret value, not the client secret ID."\n  }\n}',
    jsonWalkthrough: [
      'A python-requests client on 203.0.113.164 failing with 7000215 on Enterprise-Graph-Backup proves an external actor retained a deleted/revoked secret and failed to authenticate.'
    ],
    commandTitle: 'KQL Hunt for Service-Principal 7000215 Calls From Unknown IPs',
    commandSample: '// Compare 7000215 callers against IPs that legitimately ran the app successfully\nlet GoodIPs = AADServicePrincipalSignInLogs | where TimeGenerated > ago(30d) and ResultType == "0" | distinct AppId, IPAddress;\nAADServicePrincipalSignInLogs | where TimeGenerated > ago(7d) and ResultType == "7000215"\n| join kind=leftanti GoodIPs on AppId, IPAddress\n| summarize Hits=count() by AppDisplayName, AppId, IPAddress, UserAgent\n| order by Hits desc',
    commandOutputTitle: 'Sample KQL Unknown-IP Secret Replay Table',
    commandOutputSample: 'AppDisplayName          AppId                                IPAddress       UserAgent              Hits\n--------------          -----                                ---------       ---------              ----\nEnterprise-Graph-Backup 88888888-9999-0000-1111-222222222237 203.0.113.164   python-requests/2.32.3 14',
    triageSteps: [
      'Export AADServicePrincipalSignInLogs alongside Entra AuditLogs and inspect inside AuditVane or Sentinel.',
      'Compare the 7000215 source IP against historical errorCode 0 hosts running that service principal.',
      'If an external IP appears on a high-privilege app, inspect prior 30 days of errorCode 0 logs for unauthorized Graph reads.',
      'Migrate critical service principals from long-lived client secrets to certificate auth or Workload Identity Federation / Managed Identities.'
    ],
    verificationChecklist: [
      'Confirmed deleted/leaked secret no longer appears under Certificates & secrets.',
      'Verified no unauthorized secondary secret or certificate was added (AV-005).',
      'Audited prior 30-day Graph calls from any flagged external caller IP.'
    ],
    pitfalls: [
      'Remember that rotating one secret does NOT automatically delete an older overlapping secret left active on the app registration—purge every old credential explicitly.',
      'AADServicePrincipalSignInLogs require Entra ID P1/P2 diagnostic routing; standard user SigninLogs miss these events.'
    ],
    faqs: [
      { q: 'What causes AADSTS7000215 most often?', a: 'Developers accidentally pasting the Secret ID instead of the Secret Value, or an application/attacker submitting a rotated or deleted secret.' },
      { q: 'How does AADSTS7000215 differ from AADSTS7000222?', a: '7000215 flags an unrecognized/wrong/deleted secret value; 7000222 explicitly confirms a real secret whose expiration timestamp passed.' },
      { q: 'Should I monitor service principals with Workload Identity CA?', a: 'Yes—Microsoft Entra Conditional Access for Workload Identities (Entra ID Protection for Workload Identities) can bind critical service principals to trusted corporate egress IPs.' }
    ],
    relatedSlugs: [
      'aadsts7000222-expired-client-secret-hunting',
      'aadsts700016-application-not-found-entra-logs',
      'aadsts500011-resource-principal-not-found'
    ]
  },
  {
    slug: 'aadsts7000222-expired-client-secret-hunting',
    layoutVariant: 'reference',
    seoTitle: 'AADSTS7000222 Expired Client Secret Guide',
    title: 'AADSTS7000222 Reference: Expired Service Principal Secrets in Entra Logs',
    description: 'Track AADSTS7000222 expired client secret events in Entra ID service-principal logs to spot leaked old keys, secret sprawl, and automation outages.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS7000222 expired client secret',
    mitreId: 'T1078',
    relatedRules: ['AV-005', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-18',
    directAnswer: 'AADSTS7000222 (InvalidClientSecretExpired) indicates an application submitted a genuine Microsoft Entra ID client secret whose expiration date has passed. While operationally common when secrets lapse, external AADSTS7000222 hits from unknown IPs prove an adversary possesses an authentic historic secret—exposing old repository leaks, unrotated vendor connectors, or stale CI backups.',
    intro: [
      'Every secret created inside Microsoft Entra ID App Registrations carries an explicit expiration timestamp (up to 24 months by default). The moment an integration forgets to rotate before expiry, calls stop succeeding and emit status.errorCode 7000222 inside AADServicePrincipalSignInLogs.',
      'From a security angle, AADSTS7000222 mirrors AADSTS50055 for human passwords: it confirms the submitted secret ACTUALLY existed and matched your tenant’s app registration before timing out. Seeing 7000222 from outside known infrastructure tells defenders a real secret escaped into the wild—even if expiry saved the day.'
    ],
    deepDive: [
      'A classic blind spot occurs when teams issue a new secret during rotation without revoking the expiring key, or leave old secrets sitting inside archived Git repositories and abandoned SaaS integrations. Months later, a threat actor scraping public code repositories tries the expired secret and triggers 7000222 from an external VPS.',
      'Always compare the 7000222 caller IP against the app’s active errorCode 0 IP set. If your real server is running happily while an unknown foreign IP triggers 7000222, immediately audit whether that same actor grabbed the newly rotated replacement key too.'
    ],
    scenario: 'A production HR integration runs smoothly from 192.0.2.50, yet AADServicePrincipalSignInLogs suddenly emits four AADSTS7000222 hits from 198.51.100.219 using curl/8.7.1. Checking AuditVane confirms an external actor tried replaying an expired secret scraped from a former contractor’s public repo—triggering immediate secret hygiene checks across all sibling keys in that repository.',
    fieldTable: [
      ['status.errorCode = 7000222', 'Authentic client secret passed expiry', 'External hit proves historic secret exposure'],
      ['appDisplayName / appId', 'Workload identity whose secret leaked', 'Audit permissions & check active replacement secrets'],
      ['ipAddress / ASN', 'Caller replaying expired secret', 'External VPS vs production server egress'],
      ['userAgent', 'Client sending expired secret', 'curl/python-requests signals scraper replay'],
      ['servicePrincipalId', 'Directory object for app identity', 'Cross-check active secrets & certificates'],
      ['resourceDisplayName', 'API requested with expired secret', 'Graph/ARM scope reveals attacker intent']
    ],
    comparisonTitle: 'Operational Expiry vs. Leaked Secret Discovery (AADSTS7000222)',
    comparisonHeaders: ['Factor', 'Missed Rotation Outage', 'Leaked Secret Replay'],
    comparisonRows: [
      ['Caller IP', 'Known production server / CI runner', 'Unknown external hosting VPS / cloud IP'],
      ['Active Successes', 'Zero errorCode 0 (app is down)', 'App still succeeds normally from prod IP'],
      ['User-Agent', 'Expected MSAL / vendor connector SDK', 'Generic curl, python-requests, or scanner UA'],
      ['Security Action', 'Rotate secret into Key Vault + set alerts', 'Scan public repos, rotate all sibling keys & audit']
    ],
    jsonTitle: 'Entra ID AADSTS7000222 Expired Client Secret JSON',
    jsonSample: '{\n  "id": "sp-7000222-r38",\n  "createdDateTime": "2026-12-15T04:50:11Z",\n  "appDisplayName": "HR-Connector-Prod",\n  "appId": "99999999-0000-1111-2222-333333333338",\n  "resourceDisplayName": "Microsoft Graph",\n  "ipAddress": "198.51.100.219",\n  "userAgent": "curl/8.7.1",\n  "status": {\n    "errorCode": 7000222,\n    "failureReason": "The provided client secret keys for app 99999999-0000-1111-2222-333333333338 are expired."\n  }\n}',
    jsonWalkthrough: [
      'Even though expiry blocked curl/8.7.1 from minting a Graph token, receiving 7000222 proves an authentic HR-Connector-Prod secret leaked externally—check the contractor’s repos immediately.'
    ],
    commandTitle: 'KQL Hunt Separating Leaked-Key 7000222 Probes From Prod Outages',
    commandSample: '// Find apps succeeding from prod IPs while throwing 7000222 from different external IPs\nlet HealthyApps = AADServicePrincipalSignInLogs | where TimeGenerated > ago(7d) and ResultType == "0" | summarize ProdIPs=make_set(IPAddress, 10) by AppId;\nAADServicePrincipalSignInLogs | where TimeGenerated > ago(7d) and ResultType == "7000222"\n| join kind=inner HealthyApps on AppId\n| where not(ProdIPs has IPAddress)\n| project TimeGenerated, AppDisplayName, AppId, IPAddress, UserAgent, ProdIPs',
    commandOutputTitle: 'Sample KQL External Expired-Secret Alert',
    commandOutputSample: 'TimeGenerated        AppDisplayName    AppId                                IPAddress       UserAgent  ProdIPs\n-------------        --------------    -----                                ---------       ---------  -------\n2026-12-15T04:50:11Z HR-Connector-Prod 99999999-0000-1111-2222-333333333338 198.51.100.219  curl/8.7.1 ["192.0.2.50"]',
    triageSteps: [
      'Inspect AADServicePrincipalSignInLogs in Sentinel or exported JSON inside AuditVane for 7000222.',
      'Check if the affected app is actively succeeding from production IPs—if yes, treat external 7000222 as a confirmed historic secret leak.',
      'Scan GitHub/GitLab/CI logs for exposed credentials tied to that appId and rotate any active replacement secret too.',
      'Delete expired secrets explicitly and replace long-lived secrets with certificate auth or federated credentials.'
    ],
    verificationChecklist: [
      'Removed expired secret entries and audited all active secrets/certificates on the app.',
      'Confirmed sibling secrets in any exposed repo or ticket were rotated.',
      'Reviewed historical 90-day Graph calls before the secret expired.'
    ],
    pitfalls: [
      'Never grant 5-year or non-expiring credentials to silence 7000222 outages; shorter lifetimes limit blast radius and expose forgotten keys faster.',
      'Verify whether historical unauthorized access occurred BEFORE the secret reached expiry.'
    ],
    faqs: [
      { q: 'Does AADSTS7000222 prove an expired secret was authentic?', a: 'Yes—Entra checks the key matched an existing expired secret entry before returning 7000222, unlike 7000215 for arbitrary invalid strings.' },
      { q: 'If the secret is expired, why still investigate?', a: 'External replay suggests a real secret leaked via source control, chat, or vendor breach—sibling active secrets may also be exposed.' },
      { q: 'What eliminates client-secret sprawl permanently?', a: 'Migrating cloud pipelines and Azure apps to Workload Identity Federation or Managed Identities removes static secrets entirely.' }
    ],
    relatedSlugs: [
      'aadsts7000215-invalid-client-secret-entra',
      'aadsts50055-expired-password-entra-sign-in',
      'aadsts700016-application-not-found-entra-logs'
    ]
  },
  {
    slug: 'aadsts700082-expired-refresh-token-entra-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'AADSTS700082 Expired Refresh Token Guide',
    title: 'AADSTS700082 Walkthrough: Expired Refresh Token Hunting in Entra ID Logs',
    description: 'Decode AADSTS700082 inactive refresh-token expiry logs in Entra ID to spot dormant stolen OAuth tokens resurfacing months after an initial breach.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS700082 expired refresh token',
    mitreId: 'T1550',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-19',
    directAnswer: 'AADSTS700082 (RefreshTokenExpired) indicates an OAuth refresh token expired due to inactivity—by default after 90 days without redeeming a new token (or 24 hours for certain SPA flows). In DFIR hunting, external AADSTS700082 events reveal dormant stolen AiTM or device-code refresh tokens resurfacing long after an undetected compromise, exposing legacy infrastructure and past exposure windows.',
    intro: [
      'Refresh tokens minted by Microsoft Entra ID stay valid through sliding inactivity windows (defaulting to 90 days on confidential and public clients, shorter for SPA flows). When an idle token sits unused past that threshold and someone finally attempts to redeem it, Entra writes status.errorCode 700082 into non-interactive Sign-In logs.',
      'In forensics, AADSTS700082 works like an archeological fossil. Because an attacker had to legitimately acquire a valid refresh token previously—via AiTM phishing, Device Code abuse, or infostealer theft—an unexpected external 700082 hit signals an earlier intrusion that may never have been detected or remediated.'
    ],
    deepDive: [
      'Remember that normal employees returning from extended leave or opening an unused laptop after three months also trigger 700082. Separate benign returns from resurfacing attackers by checking userAgent (axios, Go-http-client, python-requests), originalTransferMethod (deviceCodeFlow), and source IP ASN.',
      'If an external IP triggers 700082 on an active employee who NEVER rotated their password, immediately search backward across 90 to 180 days of logs for the original login that minted that token—and revoke current sessions anyway.'
    ],
    scenario: 'A senior researcher (bio.lead@contoso-demo.invalid) emits AADSTS700082 inside AADNonInteractiveUserSignInLogs from 192.0.2.184 using originalTransferMethod = deviceCodeFlow and Go-http-client/1.1 after 94 days of inactivity. Loading the export into AuditVane surfaces AV-003 and AV-006, prompting IR to audit historic MailItemsAccessed and rotate credentials even though the old token finally expired.',
    fieldTable: [
      ['status.errorCode = 700082', 'Refresh token expired due to inactivity', 'Fossil indicator of aged stolen OAuth token'],
      ['isInteractive = false', 'Background token-refresh call', 'Search AADNonInteractiveUserSignInLogs specifically'],
      ['incomingTokenType = refreshToken', 'Artifact presented at token endpoint', 'Confirms long-lived token rather than password'],
      ['originalTransferMethod', 'How token was originally obtained', 'deviceCodeFlow flags historic phishing event'],
      ['userAgent', 'Client attempting token redemption', 'Programmatic UA confirms attacker tooling'],
      ['ipAddress / ASN', 'Network trying to wake dormant token', 'External VPS vs employee returning laptop']
    ],
    comparisonTitle: 'Returning Employee Laptop vs. Dormant Stolen Token (AADSTS700082)',
    comparisonHeaders: ['Signal', 'Idle Employee Device / Leave', 'Dormant Stolen Token Resurfacing'],
    comparisonRows: [
      ['Origin IP / Device', 'Corporate laptop GUID & known ISP', 'Blank deviceId, foreign VPS/proxy ASN'],
      ['User-Agent', 'Outlook Desktop, Teams, Edge/Chrome', 'Go-http-client, axios, python-requests'],
      ['Transfer Method', 'Standard PRT or browser SSO', 'deviceCodeFlow or unexpected FOCI client'],
      ['Follow-Up', 'User signs in interactively once and resumes', 'Abrupt failure; investigate historic breach window']
    ],
    jsonTitle: 'Entra ID AADSTS700082 Inactive Refresh Token JSON',
    jsonSample: '{\n  "id": "signin-700082-s39",\n  "createdDateTime": "2026-12-15T16:22:08Z",\n  "userPrincipalName": "bio.lead@contoso-demo.invalid",\n  "appDisplayName": "Microsoft Office",\n  "ipAddress": "192.0.2.184",\n  "isInteractive": false,\n  "incomingTokenType": "refreshToken",\n  "originalTransferMethod": "deviceCodeFlow",\n  "userAgent": "Go-http-client/1.1",\n  "status": {\n    "errorCode": 700082,\n    "failureReason": "The refresh token has expired due to inactivity."\n  }\n}',
    jsonWalkthrough: [
      'A 90-day-old deviceCodeFlow token resurfaced on 192.0.2.184 via Go-http-client/1.1—proving the expiry gate stopped replay today while pointing directly back to an uninvestigated phish three months earlier.'
    ],
    commandTitle: 'KQL Hunt for External Dormant Refresh-Token Replays (AADSTS700082)',
    commandSample: '// Catch aged refresh tokens waking up on unmanaged/scripted external clients\nAADNonInteractiveUserSignInLogs\n| where TimeGenerated > ago(14d) and ResultType == "700082"\n| where OriginalTransferMethod == "deviceCodeFlow" or UserAgent has_any ("Go-http", "python", "axios", "curl")\n| project TimeGenerated, UserPrincipalName, IPAddress, UserAgent, OriginalTransferMethod, AppDisplayName\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Dormant Token Alert',
    commandOutputSample: 'TimeGenerated        UserPrincipalName             IPAddress     UserAgent          OriginalTransferMethod\n-------------        -----------------             ---------     ---------          ----------------------\n2026-12-15T16:22:08Z bio.lead@contoso-demo.invalid 192.0.2.184   Go-http-client/1.1 deviceCodeFlow',
    triageSteps: [
      'Export AADNonInteractiveUserSignInLogs alongside standard Sign-In JSON and load into AuditVane.',
      'Filter for AADSTS700082 combined with AV-003 scripted User-Agents or deviceCodeFlow markers.',
      'Audit prior mailbox forwarding rules (AV-001/AV-008) and MFA methods (AV-004) in case persistence survived separately.',
      'Revoke active sessions and reset passwords for any user tied to a suspicious resurfacing 700082 token.'
    ],
    verificationChecklist: [
      'Verified no active secondary refresh tokens or OAuth consents remain.',
      'Searched historical logs for the original login timestamp and phishing vector.',
      'Reviewed blocking Device Code Flow via Conditional Access.'
    ],
    pitfalls: [
      'SPA refresh tokens expire in 24 hours by design, generating far higher 700082 volume than classic 90-day client tokens—filter on appId, deviceId, and User-Agent.',
      'Never close an external 700082 hit assuming "expired means safe" without checking for mailbox rules or OAuth apps planted earlier.'
    ],
    faqs: [
      { q: 'How long before an inactive Entra refresh token triggers AADSTS700082?', a: 'By default, 90 days of inactivity for standard confidential/public clients, and 24 hours for single-page application (SPA) refresh tokens.' },
      { q: 'How is AADSTS700082 different from AADSTS50173?', a: '700082 expires simply from inactivity over time; 50173 fails because the token was explicitly revoked via password reset or admin session revocation.' },
      { q: 'Why does AADSTS700082 appear mostly in non-interactive logs?', a: 'Refresh-token redemptions happen automatically behind the scenes without prompting the user interactively.' }
    ],
    relatedSlugs: [
      'aadsts50173-revoked-token-post-password-reset',
      'aadsts70043-sign-in-frequency-ca-token-logs',
      'originaltransfermethod-device-code-qr-logs'
    ]
  },
  {
    slug: 'aadsts70043-sign-in-frequency-ca-token-logs',
    layoutVariant: 'hunting',
    seoTitle: 'AADSTS70043 Sign-In Frequency Log Guide',
    title: 'AADSTS70043 Hunting: CA Sign-In Frequency Token Expirations in Entra Logs',
    description: 'Hunt AADSTS70043 Conditional Access sign-in frequency failures in Entra ID logs to spot stolen AiTM refresh tokens expiring at policy boundaries.',
    pillar: 'entra-aitm',
    pillarLabel: 'Entra ID & AiTM Detection',
    primaryKeyword: 'AADSTS70043 sign-in frequency',
    mitreId: 'T1550',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-19',
    directAnswer: 'AADSTS70043 (RefreshTokenExpiredDueToSignInFrequency) means a refresh token was rejected because a Conditional Access Sign-In Frequency policy requires fresh interactive re-authentication after a set interval. In DFIR hunting, non-interactive AADSTS70043 spikes from foreign VPS IPs pinpoint stolen AiTM or infostealer refresh tokens colliding with strict session-lifetime controls.',
    intro: [
      'Conditional Access Sign-In Frequency (SIF) caps how long a user can silently refresh access tokens before Entra demands interactive login again—for example, every 4 hours for Global Admins or every 24 hours for unmanaged browsers. When that clock runs out, background token exchanges emit status.errorCode 70043.',
      'Unlike AADSTS70044 (which tracks interactive session expiry/max age checks), AADSTS70043 specifically hits refresh-token exchanges—making it a premier hunting surface for automated attacker scripts trying to maintain persistent mailbox or Graph API access.'
    ],
    deepDive: [
      'Legitimate corporate users hit 70043 occasionally, immediately followed by a single interactive errorCode 0 from their compliant laptop once they click Re-authenticate. An attacker’s stolen token script cannot pass the fresh interactive MFA/device prompt—so it keeps firing repeated non-interactive 70043 failures from an external VPS until defenders notice or the attacker gives up.',
      'Pairing 70043 bursts with sessionId backwards lookups immediately identifies the initial compromised login and reveals how long the adversary held live access before SIF severed it.'
    ],
    scenario: 'A cloud architect (cloud.arch@contoso-demo.invalid) sits under a 12-hour CA Sign-In Frequency rule. Overnight, AADNonInteractiveUserSignInLogs logs 16 AADSTS70043 failures from 203.0.113.118 running node-fetch/3.3.2 with zero interactive follow-up login. Importing the JSON into AuditVane illuminates AV-003 and AV-006, proving SIF severed a stolen token—and exposing a live prior session requiring immediate IR.',
    fieldTable: [
      ['status.errorCode = 70043', 'Refresh token hit CA Sign-In Frequency', 'Policy stopped silent refresh; check prior window'],
      ['isInteractive = false', 'Background refresh-token exchange', 'Lives primarily in AADNonInteractiveUserSignInLogs'],
      ['sessionId', 'Session GUID governed by SIF timer', 'Pivot backwards to inspect initial 0 issuance'],
      ['appliedConditionalAccessPolicies[]', 'SIF policy enforcing expiration', 'Names exact re-auth frequency rule'],
      ['userAgent', 'Script or browser hitting SIF wall', 'node-fetch/axios marks attacker poller'],
      ['ipAddress / ASN', 'Network stalled at re-auth gate', 'External VPS vs employee office laptop']
    ],
    comparisonTitle: 'AADSTS70043 vs. AADSTS70044 Sign-In Frequency Failures',
    comparisonHeaders: ['Error Code', 'Artifact Expired', 'Log Stream Where Most Visible'],
    comparisonRows: [
      ['70043', 'OAuth refresh token expired due to SIF', 'AADNonInteractiveUserSignInLogs (background)'],
      ['70044', 'Interactive session exceeded CA max age', 'SigninLogs (front-channel browser redirect)'],
      ['50078', 'MFA claim expired per policy', 'Interactive or non-interactive depending on app'],
      ['700082', 'Refresh token expired from 90d inactivity', 'AADNonInteractiveUserSignInLogs']
    ],
    jsonTitle: 'Entra ID AADSTS70043 Sign-In Frequency Failure JSON',
    jsonSample: '{\n  "id": "signin-70043-t40",\n  "createdDateTime": "2026-12-16T03:45:10Z",\n  "userPrincipalName": "cloud.arch@contoso-demo.invalid",\n  "appDisplayName": "Microsoft Graph",\n  "ipAddress": "203.0.113.118",\n  "isInteractive": false,\n  "incomingTokenType": "refreshToken",\n  "sessionId": "ff66aa77-0000-4000-8000-700430000040",\n  "userAgent": "node-fetch/3.3.2",\n  "conditionalAccessStatus": "failure",\n  "status": {\n    "errorCode": 70043,\n    "failureReason": "The refresh token has expired or is invalid due to sign-in frequency checks by conditional access."\n  }\n}',
    jsonWalkthrough: [
      'Remember the forensic trap: SIF killed the token at hour 12, which means the attacker ALREADY enjoyed up to 12 hours of silent Graph access under sessionId ff66aa77-0000-4000-8000-700430000040 before 70043 fired.'
    ],
    commandTitle: 'KQL Hunt for Repeated External AADSTS70043 Token Poll Failures',
    commandSample: '// Catch non-interactive 70043 bursts lacking compliant device or using script UAs\nAADNonInteractiveUserSignInLogs\n| where TimeGenerated > ago(7d) and ResultType == "70043"\n| summarize Failures=count(), Apps=make_set(AppDisplayName, 5) by UserPrincipalName, IPAddress, UserAgent, SessionId\n| where Failures >= 4 or UserAgent has_any ("node-fetch", "axios", "python", "go-http")\n| order by Failures desc',
    commandOutputTitle: 'Sample KQL SIF-Blocked Poller Table',
    commandOutputSample: 'UserPrincipalName               IPAddress       UserAgent        SessionId                            Failures\n-----------------               ---------       ---------        ---------                            --------\ncloud.arch@contoso-demo.invalid 203.0.113.118   node-fetch/3.3.2 ff66aa77-0000-4000-8000-700430000040 16',
    triageSteps: [
      'Merge AADNonInteractiveUserSignInLogs and SigninLogs inside AuditVane and filter errorCode 70043.',
      'Pivot on the matching sessionId across the preceding 48 hours to inspect every API/mail action the token executed before expiry.',
      'Check Directory Audits (AV-004, AV-005, AV-011) and Purview UAL (AV-001, AV-007) for post-exploitation.',
      'Reset the password, revoke sessions explicitly, and enforce Phishing-Resistant MFA on privileged roles.'
    ],
    verificationChecklist: [
      'Reviewed full pre-expiry activity under the compromised sessionId.',
      'Verified zero fresh errorCode 0 logins issued from the external IP.',
      'Balanced CA Sign-In Frequency duration (strict for admins/unmanaged, reasonable for compliant).'
    ],
    pitfalls: [
      'Setting aggressive 1-hour SIF rules across regular office laptops drives prompt fatigue without stopping real-time AiTM capture during the first minute.',
      'Always audit what happened BEFORE 70043 fired—SIF only ends an existing session, it does not erase prior exfiltration.'
    ],
    faqs: [
      { q: 'Does AADSTS70043 stop AiTM phishing?', a: 'No—it limits how long a stolen refresh token remains usable silently, capping post-theft persistence and creating a loud failure signal when scripts keep polling.' },
      { q: 'What is the difference between 70043 and 70044?', a: '70043 targets expired refresh tokens failing CA Sign-In Frequency, while 70044 flags expired interactive browser sessions exceeding CA max age.' },
      { q: 'Why do federated users sometimes see premature 70043 errors?', a: 'Missing or unsynced LastPasswordChangeTimestamp attributes from on-premises IdPs/AD FS can cause Entra to miscompute session age and emit premature 70043/70044 errors.' }
    ],
    relatedSlugs: [
      'aadsts70044-session-max-age-expired-entra',
      'aadsts50078-mfa-expired-reauth-entra-logs',
      'aadsts700082-expired-refresh-token-entra-logs'
    ]
  }
];

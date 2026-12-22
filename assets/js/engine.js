(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.AuditVaneEngine = factory();
  }
}(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  const RECORD_TYPES = {
    1: 'ExchangeAdmin',
    2: 'ExchangeItem',
    3: 'ExchangeItemGroup',
    4: 'SharePoint',
    6: 'SharePointFileOperation',
    8: 'AzureActiveDirectory',
    9: 'AzureActiveDirectoryAccountLogon',
    10: 'DataCenterSecurityCmdlet',
    11: 'ComplianceDLPSharePoint',
    12: 'Sway',
    13: 'ComplianceDLPExchange',
    14: 'SharePointSharingOperation',
    15: 'AzureActiveDirectoryStsLogon',
    18: 'SecurityComplianceCenterEOPCmdlet',
    20: 'PowerBIAudit',
    24: 'Discovery',
    25: 'MicrosoftTeams',
    28: 'ThreatIntelligence',
    29: 'MailSubmission',
    30: 'MicrosoftFlow',
    50: 'ExchangeItemAggregated',
    64: 'AirInvestigation'
  };

  const ENTRA_ERROR_CODES = {
    0: 'Success',
    500011: 'Resource principal not found',
    50011: 'Redirect URI mismatch',
    50020: 'Unauthorized external guest',
    50034: 'User account does not exist',
    50053: 'Account locked (Smart Lockout)',
    50055: 'Password expired',
    50056: 'Invalid or null password',
    50057: 'User account disabled',
    50058: 'Silent sign-in user action needed',
    50072: 'MFA enrollment required',
    50074: 'Strong authentication (MFA) required',
    50076: 'MFA required due to location/risk policy',
    50078: 'MFA expired; re-authentication required',
    50079: 'User required to register security info',
    50089: 'Flow token expired',
    50097: 'Device authentication required',
    50105: 'User not assigned to application',
    50126: 'Invalid username or password',
    50121: 'Authentication failed or declined',
    500121: 'MFA challenge declined or failed',
    50131: 'Conditional Access evaluation error',
    50133: 'Session revoked / not valid',
    50140: 'Keep me signed in interrupt',
    50144: 'On-premises AD password expired',
    50158: 'External security challenge required',
    50173: 'Fresh token revoked after password reset',
    50199: 'CmsiInterrupt session prompt',
    53000: 'Compliant device required',
    53001: 'Hybrid/domain joined device required',
    53002: 'Intune managed app required',
    53003: 'Blocked by Conditional Access',
    530032: 'Blocked by Conditional Access security policy',
    530034: 'Delegated admin blocked (suspicious activity)',
    530035: 'Blocked by Security Defaults',
    65001: 'Missing OAuth user/admin consent',
    65004: 'User declined OAuth consent',
    700016: 'Application not found in directory',
    7000215: 'Invalid client secret provided',
    7000222: 'Expired client secret or certificate',
    700082: 'Refresh token expired due to inactivity',
    70011: 'Invalid OAuth scope requested',
    70016: 'Device code authorization pending',
    70043: 'Token failed Conditional Access sign-in frequency',
    70044: 'Session control max age expired',
    9002313: 'Invalid or malformed OAuth request',
    900561: 'Endpoint expects POST request'
  };

  const RULE_PACKS = [
    { id: 'core', label: 'Core BEC & AiTM', count: 12 },
    { id: 'exchange', label: 'Exchange Online', count: 18 },
    { id: 'entra', label: 'Entra ID & AADSTS', count: 16 },
    { id: 'oauth', label: 'OAuth & Persistence', count: 16 },
    { id: 'collab', label: 'SharePoint & Teams', count: 13 },
    { id: 'purview', label: 'DLP, Labels & eDiscovery', count: 9 },
    { id: 'power', label: 'Power Platform & Copilot', count: 6 },
    { id: 'xdr', label: 'Defender XDR', count: 10 },
    { id: 'graph', label: 'Graph API & Intune', count: 8 }
  ];

  const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, hunting: 1, clean: 0 };

  const HIGH_RISK_SCOPES_RE = /(mail\.readwrite|mail\.send|files\.readwrite\.all|rolemanagement\.readwrite\.directory|approleassignment\.readwrite\.all|application\.readwrite\.all|directory\.readwrite\.all|policy\.readwrite\.conditionalaccess|mailboxsettings\.readwrite|sites\.fullcontrol\.all)/i;
  const LEGACY_APP_RE = /^(imap4|pop3|smtp|authenticated smtp|exchange activesync|other clients)$/;
  const LEGACY_UA_RE = /(imap|pop3|smtpauth|legacyauth)/i;
  const SCRIPT_UA_RE = /(python-requests|python\/|axios\/|node-fetch|go-http-client|curl\/|boto3|postmanruntime|powershell|edge\/18\.|msie |libwww|wget\/|okhttp\/)/i;
  const RECON_KW_RE = /\b(wire|invoice|bank|ach|iban|routing|password|credential|mfa|payroll|payment|swift|remittance|secret|token)\b/i;
  const INBOX_STEALTH_RE = /(deletemessage|markasread|movetofolder|forwardto|redirectto|forwardasattachmentto|rss feeds|rss subscriptions|conversation history|deleted items|junk email)/i;
  const PRIVATE_IP_RE = /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.|::1$)/;
  const RANSOM_EXT_RE = /\.(locked|encrypted|enc|crypt|lockbit|akira|blackcat|ryuk|conti|revil|wannacry|hive|crypted|pay)$/i;
  const FORM_PHISH_KW_RE = /(password|verify|login|sign.?in|microsoft|office|mfa|payroll|w-?2|hr|urgent|suspended|invoice|wire|docusign|reset)/i;
  const HIGH_VALUE_GRAPH_RE = /\/(me|users\/[^/]+)\/(messages|mailfolders|drive|insights|chats|events|authentication)|\/sites\/|\/drives\/|\/rolemanagement\/|\/directoryroles|\/applications|\/serviceprincipals|\/policies\/conditionalaccess/i;
  const GRAPH_MSG_SCRAPE_RE = /\/(me|users\/[^/]+)\/(messages|mailfolders)/i;
  const GRAPH_DRIVE_SCRAPE_RE = /\/(me\/drive|drives\/|sites\/[^/]+\/drive|shares\/)/i;
  const GRAPH_ROLE_PATH_RE = /\/(rolemanagement|directoryroles|roleassignments|oauth2permissiongrants|approleassignments|applications|serviceprincipals|policies\/conditionalaccess)/i;
  const SUSPICIOUS_ATTACH_EXT_RE = /\.(iso|vhd|vhdx|img|lnk|js|jse|vbs|vbe|wsf|hta|ps1|bat|cmd|scr|exe|dll|one|chm|msi|zip|rar|7z|html|htm|svg)$/i;
  const OS_WIN_RE = /windows/i;
  const OS_MAC_RE = /macintosh|mac os/i;
  const OS_LINUX_RE = /linux|x11|ubuntu/i;
  const OS_IOS_RE = /iphone|ipad|ios/i;
  const OS_ANDROID_RE = /android/i;
  const EXTERNAL_GUEST_RE = /#ext#|guest|external/i;

  function detectOsFamily(ua) {
    if (!ua) return '';
    if (OS_IOS_RE.test(ua)) return 'iOS';
    if (OS_ANDROID_RE.test(ua)) return 'Android';
    if (OS_WIN_RE.test(ua)) return 'Windows';
    if (OS_MAC_RE.test(ua)) return 'macOS';
    if (OS_LINUX_RE.test(ua)) return 'Linux';
    return '';
  }

  // 108 Verified, Deterministic, Non-Overlapping Detection Rules (AV-001 to AV-108)
  const DETECTION_RULES = [
    // === CORE BEC & AiTM BASELINE (12) ===
    { id: 'AV-001', pack: 'core', severity: 'critical', mitre: 'T1114.003', tactic: 'Collection', sources: ['Purview UAL'],
      title: 'Stealth or Forwarding Inbox Rule',
      description: 'Inbox rule created or modified with hiding actions (DeleteMessage, MarkAsRead, MoveToFolder to RSS/Conversation History/Deleted Items) or external forwarding.',
      fpNote: 'Legitimate user rules filing newsletters or automated system notifications into subfolders.',
      remediation: 'Run Get-InboxRule -Mailbox <UPN> -IncludeHidden, remove malicious rules, revoke sessions, and check MailItemsAccessed.',
      kql: 'OfficeActivity | where Operation in ("New-InboxRule","Set-InboxRule","UpdateInboxRules") | project TimeGenerated, UserId, ClientIP, Parameters',
      guide: 'auditvane-rule-av-001-stealth-inboxrule' },
    { id: 'AV-002', pack: 'core', severity: 'critical', mitre: 'T1078.004', tactic: 'Initial Access', sources: ['Entra Sign-In', 'Purview UAL'],
      title: 'Legacy Auth Protocol Sign-In (IMAP / POP3 / SMTP)',
      description: 'Authentication using legacy clients (IMAP4, POP3, Authenticated SMTP, Exchange ActiveSync, Other clients) that bypass modern interactive MFA.',
      fpNote: 'Unmigrated multifunction printers, scanners, or approved SMTP relay service accounts.',
      remediation: 'Block legacy authentication via Conditional Access and Set-CASMailbox, then rotate credentials for affected accounts.',
      kql: 'SigninLogs | where ClientAppUsed in ("IMAP4","POP3","SMTP","Authenticated SMTP","Exchange ActiveSync","Other clients")',
      guide: 'auditvane-rule-av-002-legacy-auth-tuning' },
    { id: 'AV-003', pack: 'core', severity: 'critical', mitre: 'T1550.001', tactic: 'Lateral Movement', sources: ['Entra Sign-In', 'Purview UAL', 'Graph / Intune'],
      title: 'Programmatic or Phishing-Kit User-Agent',
      description: 'HTTP traffic or sign-in using scripted User-Agents (python-requests, axios, curl, Go-http-client, Boto3, PostmanRuntime, PowerShell, Edge/18 spoofs).',
      fpNote: 'Authorized automation scripts, CI/CD runners, or SOC Graph PowerShell collection workstations.',
      remediation: 'Correlate source IP/ASN with known admin hosts; if unrecognized, revoke refresh tokens and inspect session activity.',
      kql: 'SigninLogs | where UserAgent has_any ("python","axios","curl","go-http","node-fetch","postman","powershell","edge/18")',
      guide: 'auditvane-rule-av-003-scripted-user-agent' },
    { id: 'AV-004', pack: 'core', severity: 'critical', mitre: 'T1098.005', tactic: 'Persistence', sources: ['Entra Audit', 'Purview UAL'],
      title: 'Unauthorized MFA or Security Info Change',
      description: 'User or admin registered, modified, or deleted MFA/security info methods or StrongAuthenticationMethod properties in Entra ID.',
      fpNote: 'New employee onboarding, phone upgrades, or scheduled helpdesk-assisted MFA resets.',
      remediation: 'Audit newly registered Authenticator apps, phone numbers, or FIDO2 keys in Entra ID and delete attacker-added factors.',
      kql: 'AuditLogs | where OperationName has_any ("security info","StrongAuthentication","authentication method")',
      guide: 'auditvane-rule-av-004-rogue-mfa-forensics' },
    { id: 'AV-005', pack: 'core', severity: 'high', mitre: 'T1528', tactic: 'Credential Access', sources: ['Entra Audit', 'Purview UAL'],
      title: 'Illicit OAuth Consent or Service Principal Credential',
      description: 'OAuth consent granted, OAuth2PermissionGrant added, app role assigned, or service principal credential/application created.',
      fpNote: 'Approved SaaS integrations deployed through Change Management or verified publisher catalogs.',
      remediation: 'Inspect Enterprise Applications > Permissions, revoke unapproved grants, and disable user consent to unverified apps.',
      kql: 'AuditLogs | where OperationName in ("Consent to application","Add OAuth2PermissionGrant","Add app role assignment to service principal","Add service principal credentials","Add application")',
      guide: 'auditvane-rule-av-005-oauth-consent-triage' },
    { id: 'AV-006', pack: 'core', severity: 'high', mitre: 'T1110', tactic: 'Credential Access', sources: ['Entra Sign-In'],
      title: 'High-Risk or Conditional Access Anomaly Sign-In',
      description: 'Entra ID flagged medium/high sign-in risk, Conditional Access failure (53003), MFA challenge (50074/50076), or invalid credential event (50126).',
      fpNote: 'Users mistyping passwords (50126), traveling employees (50076), or corporate VPN IP changes.',
      remediation: 'Separate brute-force bursts from successful risk sign-ins; verify unrecognized ASNs out-of-band and enforce Risk-based CA.',
      kql: 'SigninLogs | where RiskLevelDuringSignIn in ("high","medium") or ConditionalAccessStatus == "failure" or ResultType in ("50074","50076","53003","50126")',
      guide: 'auditvane-rule-av-006-risk-ca-anomaly' },
    { id: 'AV-007', pack: 'core', severity: 'high', mitre: 'T1114.002', tactic: 'Collection', sources: ['Purview UAL'],
      title: 'Mailbox Reconnaissance (Search / MailItemsAccessed)',
      description: 'MailItemsAccessed telemetry or mailbox/SharePoint searches matching high-value financial or credential keywords (wire, invoice, bank, ACH, password, payroll).',
      fpNote: 'Routine accounts payable, finance, legal, or IT search workflows.',
      remediation: 'Cross-check ClientIP and SessionId against Entra Sign-Ins; inspect accessed InternetMessageIds to scope data exposure.',
      kql: 'OfficeActivity | where Operation in ("MailItemsAccessed","SearchQueryInitiatedExchange","SearchQueryInitiatedSharePoint")',
      guide: 'auditvane-rule-av-007-mailbox-recon-triage' },
    { id: 'AV-008', pack: 'core', severity: 'high', mitre: 'T1114.003', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'Transport Rule or Mailbox Auto-Forwarding Change',
      description: 'Tenant transport rule, outbound spam filter forwarding policy, or mailbox ForwardingSmtpAddress modified to route mail externally.',
      fpNote: 'Approved ticketing system forwarding or legal journal/archiving rules.',
      remediation: 'Run Get-TransportRule and Get-Mailbox | Where {$_.ForwardingSmtpAddress} and remove unauthorized external redirects.',
      kql: 'OfficeActivity | where Operation in ("New-TransportRule","Set-TransportRule","Set-Mailbox","Set-HostedOutboundSpamFilterPolicy")',
      guide: 'auditvane-rule-av-008-transport-forwarding' },
    { id: 'AV-009', pack: 'core', severity: 'high', mitre: 'T1078', tactic: 'Defense Evasion', sources: ['Entra Sign-In', 'Purview UAL'],
      title: 'Multi-Country or Rapid IP Hopping Geo-Velocity',
      description: 'Single actor observed authenticating or acting across 2+ distinct countries or 3+ distinct public IP addresses in the loaded timeline.',
      fpNote: 'Users roaming across cellular networks, split-tunnel VPNs, or Apple Private Relay / cloud proxies.',
      remediation: 'Check ASN ownership (residential proxy/VPS vs corporate ISP) and verify concurrent sessions with the user.',
      kql: 'SigninLogs | summarize Countries=make_set(LocationDetails.countryOrRegion), IPs=dcount(IPAddress) by UserPrincipalName | where IPs >= 3 or array_length(Countries) >= 2',
      guide: 'auditvane-rule-av-009-geo-velocity-hopping' },
    { id: 'AV-010', pack: 'core', severity: 'high', mitre: 'T1530', tactic: 'Exfiltration', sources: ['Purview UAL', 'Defender XDR'],
      title: 'SharePoint / OneDrive Exfiltration or Anonymous Link',
      description: 'Anonymous/company-wide/secure sharing link created or burst of 3+ FileDownloaded / FileSyncDownloadedFull operations by one actor.',
      fpNote: 'Marketing assets, public handbooks, or authorized bulk project downloads.',
      remediation: 'Revoke anonymous links on sensitive sites and audit downloaded filenames for PII, IP, or credentials.',
      kql: 'OfficeActivity | where Operation in ("AnonymousLinkCreated","CompanyLinkCreated","AddedToSecureLink","SharingSet","FileDownloaded","FileSyncDownloadedFull")',
      guide: 'auditvane-rule-av-010-sharepoint-exfil-rule' },
    { id: 'AV-011', pack: 'core', severity: 'critical', mitre: 'T1098.003', tactic: 'Privilege Escalation', sources: ['Entra Audit', 'Purview UAL'],
      title: 'Privileged Role Escalation or Password Reset',
      description: 'Directory role membership added, PIM eligible role updated, or administrative password reset / StrongAuth disable performed.',
      fpNote: 'Ticketed PIM activations or helpdesk password resets verified against ITSM records.',
      remediation: 'Validate change ticket and initiator IP; revert unauthorized Global/Exchange/Privileged Role Admin grants immediately.',
      kql: 'AuditLogs | where OperationName has_any ("Add member to role","Add eligible member to role","Update role setting","Reset user password")',
      guide: 'auditvane-rule-av-011-role-escalation-reset' },
    { id: 'AV-012', pack: 'core', severity: 'high', mitre: 'T1562.008', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Audit Logging or eDiscovery Tampering',
      description: 'Attempt to alter AdminAuditLogConfig, remove mailbox searches, run ComplianceSearchAction purge/export, or execute HardDelete.',
      fpNote: 'Authorized legal eDiscovery exports or scheduled retention cleanups.',
      remediation: 'Verify UnifiedAuditLogIngestionEnabled is True and review Purview Compliance Center search/purge actions.',
      kql: 'OfficeActivity | where Operation in ("Set-AdminAuditLogConfig","Remove-MailboxSearch","New-ComplianceSearchAction","HardDelete")',
      guide: 'auditvane-rule-av-012-audit-tampering-rule' },

    // === EXCHANGE ONLINE & BEC (18: AV-013..AV-030) ===
    { id: 'AV-013', pack: 'exchange', severity: 'high', mitre: 'T1070', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Inbox Rule Removed or Disabled (Cleanup Indicator)',
      description: 'Remove-InboxRule or Disable-InboxRule executed; attackers routinely delete stealth rules after extracting payments or to erase tracks.',
      fpNote: 'User or SOC analyst intentionally cleaning up outdated mailbox rules.',
      remediation: 'Confirm whether IT/SOC executed the removal; otherwise reconstruct prior rule state from earlier UAL rows.',
      kql: 'OfficeActivity | where Operation in ("Remove-InboxRule","Disable-InboxRule")',
      guide: 'remove-inboxrule-cleanup-detection-m365' },
    { id: 'AV-014', pack: 'exchange', severity: 'medium', mitre: 'T1114.003', tactic: 'Persistence', sources: ['Purview UAL'],
      title: 'Dormant Inbox Rule Re-Enabled',
      description: 'Enable-InboxRule reactivated a previously disabled rule, potentially restoring attacker mail diversion silently.',
      fpNote: 'User re-enabling a vacation or automated filing rule.',
      remediation: 'Inspect the rule target folder/forwarding action via Get-InboxRule -IncludeHidden.',
      kql: 'OfficeActivity | where Operation == "Enable-InboxRule"',
      guide: 'disable-enable-inboxrule-audit-log-hunting' },
    { id: 'AV-015', pack: 'exchange', severity: 'high', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Exchange Transport Rule Removed',
      description: 'Remove-TransportRule deleted a tenant-wide Exchange mail-flow, disclaimer, blocking, or DLP routing control.',
      fpNote: 'Scheduled Exchange Online mail-flow policy consolidation.',
      remediation: 'Review deleted rule identity against change tickets and restore critical security mail-flow rules.',
      kql: 'OfficeActivity | where Operation == "Remove-TransportRule"',
      guide: 'remove-transportrule-defense-evasion-ual' },
    { id: 'AV-016', pack: 'exchange', severity: 'critical', mitre: 'T1114.003', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'Outbound SMTP Connector Created or Modified',
      description: 'New-OutboundConnector or Set-OutboundConnector altered external mail routing, enabling silent tenant-level relay exfiltration.',
      fpNote: 'Approved migration, signature gateway, or smart-host email security deployment.',
      remediation: 'Inspect SmartHosts and TlsSettings; disable unauthorized connectors immediately.',
      kql: 'OfficeActivity | where Operation in ("New-OutboundConnector","Set-OutboundConnector")',
      guide: 'new-outboundconnector-mail-relay-exfiltration' },
    { id: 'AV-017', pack: 'exchange', severity: 'high', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Inbound Connector Modified (Filter Bypass Risk)',
      description: 'Set-InboundConnector modified trusted sender IPs or TLS requirements, potentially bypassing Defender for Office 365 filtering.',
      fpNote: 'Updating third-party secure email gateway (SEG) egress IP ranges.',
      remediation: 'Validate SenderIPAddresses and RestrictDomainsToIPAddresses against approved gateway documentation.',
      kql: 'OfficeActivity | where Operation in ("New-InboundConnector","Set-InboundConnector")',
      guide: 'set-inboundconnector-phishing-bypass-ual' },
    { id: 'AV-018', pack: 'exchange', severity: 'high', mitre: 'T1078.004', tactic: 'Persistence', sources: ['Purview UAL'],
      title: 'Mailbox Client Protocol Enabled (Set-CASMailbox)',
      description: 'Set-CASMailbox toggled IMAP, POP3, SmtpClientAuthenticationDisabled, or EWS settings on a mailbox.',
      fpNote: 'Authorized legacy application integration or helpdesk troubleshooting.',
      remediation: 'Verify POP/IMAP/SMTP Auth flags and revert unauthorized re-enablement.',
      kql: 'OfficeActivity | where Operation == "Set-CASMailbox"',
      guide: 'set-casmailbox-legacy-protocol-audit-logs' },
    { id: 'AV-019', pack: 'exchange', severity: 'critical', mitre: 'T1562.008', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Exchange Organization-Wide Config Tampered',
      description: 'Set-OrganizationConfig altered tenant-level auditing, OAuth2ClientProfileEnabled, or external forwarding defaults.',
      fpNote: 'Authorized tenant hardening or hybrid configuration updates.',
      remediation: 'Diff modified Parameters carefully; confirm AuditDisabled remains False.',
      kql: 'OfficeActivity | where Operation == "Set-OrganizationConfig"',
      guide: 'set-organizationconfig-exchange-audit-tampering' },
    { id: 'AV-020', pack: 'exchange', severity: 'medium', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'OWA Mailbox Policy Modified',
      description: 'Set-OwaMailboxPolicy changed webmail attachment controls, offline access, or direct file access restrictions.',
      fpNote: 'IT relaxing or tightening webmail usability rules.',
      remediation: 'Inspect modified policy attributes against corporate security baselines.',
      kql: 'OfficeActivity | where Operation == "Set-OwaMailboxPolicy"',
      guide: 'set-owamailboxpolicy-weakening-audit-logs' },
    { id: 'AV-021', pack: 'exchange', severity: 'high', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Anti-Phish or Malware Filter Policy Weakened',
      description: 'Set-AntiPhishPolicy or Set-MalwareFilterPolicy altered impersonation protection, file filter exclusions, or quarantine actions.',
      fpNote: 'Routine security engineering policy tuning.',
      remediation: 'Review ExcludedDomains/ExcludedSenders and FileTypes exclusions for unauthorized entries.',
      kql: 'OfficeActivity | where Operation in ("Set-AntiPhishPolicy","Set-MalwareFilterPolicy")',
      guide: 'set-antiphishpolicy-tampering-exchange-ual' },
    { id: 'AV-022', pack: 'exchange', severity: 'high', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Hosted Content/Spam Filter Allowlist Modified',
      description: 'Set-HostedContentFilterPolicy added allowed sender domains or bypassed spam/phishing quarantine actions.',
      fpNote: 'Approved partner domain allowlisting (note: Microsoft discourages broad domain allowlists).',
      remediation: 'Strip unauthorized AllowedSenderDomains/AllowedSenders entries and re-check inbound messages.',
      kql: 'OfficeActivity | where Operation == "Set-HostedContentFilterPolicy"',
      guide: 'set-hostedcontentfilterpolicy-bypass-hunting' },
    { id: 'AV-023', pack: 'exchange', severity: 'high', mitre: 'T1484', tactic: 'Persistence', sources: ['Purview UAL'],
      title: 'Accepted or Remote Domain Policy Modified',
      description: 'New-AcceptedDomain, Set-AcceptedDomain, or Set-RemoteDomain altered domain routing or tenant-wide AutoForwardEnabled controls.',
      fpNote: 'M&A domain onboarding or sanctioned partner mail-flow changes.',
      remediation: 'Confirm domain ownership and verify AutoForwardEnabled remains False on Default remote domain.',
      kql: 'OfficeActivity | where Operation in ("New-AcceptedDomain","Set-AcceptedDomain","Set-RemoteDomain")',
      guide: 'set-remotedomain-auto-forwarding-audit-logs' },
    { id: 'AV-024', pack: 'exchange', severity: 'high', mitre: 'T1098.002', tactic: 'Persistence', sources: ['Purview UAL'],
      title: 'Mailbox FullAccess or SendAs Delegation Granted',
      description: 'Add-MailboxPermission or Add-RecipientPermission granted ongoing delegate access or SendAs spoofing rights.',
      fpNote: 'Executive assistant delegation or shared-mailbox onboarding.',
      remediation: 'Validate business need; remove unauthorized delegates via Remove-MailboxPermission / Remove-RecipientPermission.',
      kql: 'OfficeActivity | where Operation in ("Add-MailboxPermission","Add-RecipientPermission")',
      guide: 'add-mailboxpermission-fullaccess-delegation-persistence-detection' },
    { id: 'AV-025', pack: 'exchange', severity: 'medium', mitre: 'T1070', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Mailbox Delegation Permission Removed',
      description: 'Remove-MailboxPermission or Remove-RecipientPermission revoked delegation—occasionally used by attackers removing forensic persistence.',
      fpNote: 'Normal employee offboarding or access review cleanup.',
      remediation: 'Check earlier logs for matching Add-* grants from the same initiator or IP.',
      kql: 'OfficeActivity | where Operation in ("Remove-MailboxPermission","Remove-RecipientPermission")',
      guide: 'remove-mailboxpermission-coverup-audit-logs' },
    { id: 'AV-026', pack: 'exchange', severity: 'high', mitre: 'T1098.002', tactic: 'Persistence', sources: ['Purview UAL'],
      title: 'Mailbox Folder Permission Tampering',
      description: 'Add-MailboxFolderPermission, Set-MailboxFolderPermission, or UpdateFolderPermissions exposed Inbox/Calendar/Sent folders.',
      fpNote: 'Calendar sharing between colleagues or assistants.',
      remediation: 'Verify FolderName is not Inbox/Top of Information Store granted to unknown external or Anonymous principals.',
      kql: 'OfficeActivity | where Operation in ("Add-MailboxFolderPermission","Set-MailboxFolderPermission","UpdateFolderPermissions")',
      guide: 'updatefolderpermissions-mailbox-audit-forensics' },
    { id: 'AV-027', pack: 'exchange', severity: 'critical', mitre: 'T1114.003', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'Exchange Journal Rule Created (Stealth Copying)',
      description: 'New-JournalRule or Set-JournalRule copies matching inbound/outbound emails transparently to an external journaling address.',
      fpNote: 'Rarely changes after initial SEC/FINRA/compliance archive deployment.',
      remediation: 'Inspect JournalEmailAddress immediately; disable and remove unauthorized journal rules.',
      kql: 'OfficeActivity | where Operation in ("New-JournalRule","Set-JournalRule")',
      guide: 'new-journalrule-stealth-exfiltration-ual' },
    { id: 'AV-028', pack: 'exchange', severity: 'medium', mitre: 'T1564', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Auto-Reply Lure or Junk Safelist Tampering',
      description: 'Set-MailboxAutoReplyConfiguration (OOO phishing lures) or Set-MailboxJunkEmailConfiguration (whitelisting attacker domains).',
      fpNote: 'Legitimate vacation auto-replies or user adding a trusted vendor to Safe Senders.',
      remediation: 'Inspect InternalMessage/ExternalMessage for payment lures and TrustedSendersAndDomains for unknown domains.',
      kql: 'OfficeActivity | where Operation in ("Set-MailboxAutoReplyConfiguration","Set-MailboxJunkEmailConfiguration")',
      guide: 'set-mailboxautoreplyconfiguration-bec-lures' },
    { id: 'AV-029', pack: 'exchange', severity: 'critical', mitre: 'T1562.008', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Mailbox Audit Bypass Enabled',
      description: 'Set-MailboxAuditBypassAssociation disables mailbox-level auditing for an identity, creating a critical blind spot.',
      fpNote: 'Legacy backup/migration service accounts (avoid whenever possible).',
      remediation: 'Verify AuditBypassEnabled is False for all human and privileged accounts.',
      kql: 'OfficeActivity | where Operation == "Set-MailboxAuditBypassAssociation"',
      guide: 'set-mailboxauditbypassassociation-detection' },
    { id: 'AV-030', pack: 'exchange', severity: 'critical', mitre: 'T1098.003', tactic: 'Privilege Escalation', sources: ['Purview UAL'],
      title: 'Exchange RBAC Role Group or Assignment Added',
      description: 'Add-RoleGroupMember or New-ManagementRoleAssignment escalated Exchange Online privileges (e.g., Organization Management, Discovery Management).',
      fpNote: 'Change-ticketed onboarding of new Exchange admins.',
      remediation: 'Revert unauthorized role assignments and investigate initiator session logs.',
      kql: 'OfficeActivity | where Operation in ("Add-RoleGroupMember","New-ManagementRoleAssignment")',
      guide: 'add-rolegroupmember-exchange-rbac-escalation' },

    // === ENTRA ID, AADSTS & AiTM (16: AV-031..AV-046) ===
    { id: 'AV-031', pack: 'entra', severity: 'critical', mitre: 'T1528', tactic: 'Initial Access', sources: ['Entra Sign-In'],
      title: 'Device Code Flow Phishing / Polling (70016)',
      description: 'Sign-in used originalTransferMethod=deviceCodeFlow or emitted AADSTS70016 authorization_pending polling typical of device-code phishing.',
      fpNote: 'Headless CLI tools (Azure CLI / PowerShell) on approved engineering hosts.',
      remediation: 'Block Device Code Flow via Conditional Access Authentication Flows policy except for named break-glass/dev hosts.',
      kql: 'SigninLogs | where OriginalTransferMethod == "deviceCodeFlow" or ResultType == "70016"',
      guide: 'device-code-phishing-detection-in-entra-id-sign-in-logs' },
    { id: 'AV-032', pack: 'entra', severity: 'high', mitre: 'T1110', tactic: 'Credential Access', sources: ['Entra Sign-In'],
      title: 'Entra Smart Lockout Triggered (AADSTS50053)',
      description: 'Account temporarily locked after repeated invalid password attempts from unfamiliar infrastructure.',
      fpNote: 'Stale cached credentials on mobile mail clients or mapped network drives.',
      remediation: 'Correlate preceding 50126 events and IP diversity to distinguish spraying from stale devices.',
      kql: 'SigninLogs | where ResultType == "50053"',
      guide: 'aadsts50053-entra-smart-lockout-forensics' },
    { id: 'AV-033', pack: 'entra', severity: 'high', mitre: 'T1078', tactic: 'Initial Access', sources: ['Entra Sign-In'],
      title: 'Expired or Null Password External Probe (50055/50056)',
      description: 'AADSTS50055 confirms the caller submitted the correct prior password (expired); AADSTS50056 probes passwordless/federated accounts.',
      fpNote: 'Users returning from leave with expired credentials.',
      remediation: 'Treat external 50055 bursts as confirmed credential leaks; rotate password and audit prior sign-ins.',
      kql: 'SigninLogs | where ResultType in ("50055","50056")',
      guide: 'aadsts50055-expired-password-entra-sign-in' },
    { id: 'AV-034', pack: 'entra', severity: 'medium', mitre: 'T1078.004', tactic: 'Initial Access', sources: ['Entra Sign-In'],
      title: 'Disabled Account Sign-In Probe (AADSTS50057)',
      description: 'Sign-in attempted against a disabled user account—common when attackers replay stale breach dumps.',
      fpNote: 'Deprovisioned user mobile apps still polling Exchange.',
      remediation: 'Check client IP/ASN and whether the same IP also targeted active accounts.',
      kql: 'SigninLogs | where ResultType == "50057"',
      guide: 'aadsts50057-disabled-account-sign-in-hunting' },
    { id: 'AV-035', pack: 'entra', severity: 'high', mitre: 'T1589', tactic: 'Reconnaissance', sources: ['Entra Sign-In'],
      title: 'User Enumeration Burst (AADSTS50034 >= 5 UPNs)',
      description: 'Single public IP triggered AADSTS50034 (user does not exist) across 5+ distinct usernames in the loaded log set.',
      fpNote: 'Misconfigured SSO integration mapping an invalid claim format.',
      remediation: 'Block source IP via Named Location CA rule and correlate against 50126 successes.',
      kql: 'SigninLogs | where ResultType == "50034" | summarize Users=dcount(UserPrincipalName) by IPAddress | where Users >= 5',
      guide: 'aadsts50034-user-not-found-enum-hunting' },
    { id: 'AV-036', pack: 'entra', severity: 'critical', mitre: 'T1110.003', tactic: 'Credential Access', sources: ['Entra Sign-In'],
      title: 'Password Spray Burst (AADSTS50126 >= 5 UPNs)',
      description: 'Single external IP generated AADSTS50126 invalid-password failures across 5+ distinct accounts.',
      fpNote: 'Shared NAT office egress during a mass password policy reset.',
      remediation: 'Check for any subsequent ResultType=0 or 50074 from the same IP; revoke matching sessions and block IP.',
      kql: 'SigninLogs | where ResultType == "50126" | summarize Users=dcount(UserPrincipalName) by IPAddress | where Users >= 5',
      guide: 'aadsts50126-invalid-credentials-spray-hunting' },
    { id: 'AV-037', pack: 'entra', severity: 'critical', mitre: 'T1621', tactic: 'Credential Access', sources: ['Entra Sign-In'],
      title: 'MFA Fatigue / Push Bombing (AADSTS500121 >= 3)',
      description: 'Actor hit 3+ AADSTS500121 MFA declined/failed events in the loaded window—strong indicator of push-bombing or credential theft.',
      fpNote: 'User experiencing poor cellular reception during legitimate login retries.',
      remediation: 'Verify number-matching enforcement; contact user out-of-band and reset password if uninitiated.',
      kql: 'SigninLogs | where ResultType == "500121" | summarize Fails=count() by UserPrincipalName, IPAddress | where Fails >= 3',
      guide: 'aadsts500121-mfa-failed-declined-fatigue-logs' },
    { id: 'AV-038', pack: 'entra', severity: 'hunting', mitre: 'T1557', tactic: 'Initial Access', sources: ['Entra Sign-In'],
      title: 'KMSI / CmsiInterrupt Session Prompt (50140/50199)',
      description: 'Keep-Me-Signed-In interrupt logged; frequently appears midway through Evilginx/Tycoon AiTM reverse-proxy phishing flows.',
      fpNote: 'Very common in normal interactive browser logins—always correlate with IP/ASN/UA shifts.',
      remediation: 'Correlate CorrelationId and SessionId against succeeding logins from unfamiliar ASNs.',
      kql: 'SigninLogs | where ResultType in ("50140","50199")',
      guide: 'aadsts50140-kmsi-interrupt-aitm-analysis' },
    { id: 'AV-039', pack: 'entra', severity: 'medium', mitre: 'T1078', tactic: 'Defense Evasion', sources: ['Entra Sign-In'],
      title: 'Unmanaged / Non-Compliant Device CA Block (53000–53002)',
      description: 'Sign-in blocked because device failed Intune compliance (53000), hybrid join (53001), or managed app (53002) requirements.',
      fpNote: 'Employees trying personal phones or newly imaged laptops before enrollment.',
      remediation: 'Confirm user owns device; if IP is foreign/VPS, assume stolen credentials colliding with device policy.',
      kql: 'SigninLogs | where ResultType in ("53000","53001","53002")',
      guide: 'aadsts53000-compliant-device-required-ca-logs' },
    { id: 'AV-040', pack: 'entra', severity: 'critical', mitre: 'T1199', tactic: 'Initial Access', sources: ['Entra Sign-In'],
      title: 'Delegated MSP Admin Blocked (AADSTS530034)',
      description: 'Partner/MSP delegated admin (GDAP/DAP) blocked due to suspicious activity in their home tenant—urgent supply-chain warning.',
      fpNote: 'Rare; treat every single hit as high-priority investigation.',
      remediation: 'Suspend partner GDAP relationship temporarily and contact the MSP security lead immediately.',
      kql: 'SigninLogs | where ResultType == "530034"',
      guide: 'aadsts530034-delegated-admin-ca-block-logs' },
    { id: 'AV-041', pack: 'entra', severity: 'high', mitre: 'T1078', tactic: 'Initial Access', sources: ['Entra Sign-In'],
      title: 'Security Policy or Defaults Block (530032/530035)',
      description: 'AADSTS530032 (risk/tenant security policy block) or AADSTS530035 (Security Defaults blocked legacy/risky auth).',
      fpNote: 'Older mail apps hitting Security Defaults on SMB tenants.',
      remediation: 'Review Identity Protection risk details and migrate blocked legacy clients to modern auth.',
      kql: 'SigninLogs | where ResultType in ("530032","530035")',
      guide: 'aadsts530032-security-policy-block-entra-logs' },
    { id: 'AV-042', pack: 'entra', severity: 'high', mitre: 'T1528', tactic: 'Credential Access', sources: ['Entra Sign-In'],
      title: 'Invalid or Expired App Client Secret (7000215/7000222)',
      description: 'Service principal authentication failed with invalid or expired secret—indicates leaked/stale secret reuse or spraying.',
      fpNote: 'Legitimate app outage during scheduled certificate/secret rotation.',
      remediation: 'Inspect calling IP address; if unfamiliar, check app credentials for unauthorized additions.',
      kql: 'AADServicePrincipalSignInLogs | where ResultType in ("7000215","7000222")',
      guide: 'aadsts7000215-invalid-client-secret-entra' },
    { id: 'AV-043', pack: 'entra', severity: 'medium', mitre: 'T1550.001', tactic: 'Lateral Movement', sources: ['Entra Sign-In'],
      title: 'Token Expired / Sign-In Frequency Collision (70043/70044/700082)',
      description: 'Session or refresh token rejected due to CA sign-in frequency, max age, or inactivity—useful when tracing post-revocation attacker retries.',
      fpNote: 'Routine browser re-authentication prompts.',
      remediation: 'Verify post-containment retries stop; foreign IPs hitting 70043 confirm stolen token replay attempts.',
      kql: 'SigninLogs | where ResultType in ("70043","70044","700082","50173","50133")',
      guide: 'aadsts70043-sign-in-frequency-ca-token-logs' },
    { id: 'AV-044', pack: 'entra', severity: 'critical', mitre: 'T1539', tactic: 'Lateral Movement', sources: ['Entra Sign-In'],
      title: 'SessionId Dual-IP or OS-Family Flip (AiTM Replay)',
      description: 'Same Entra sessionId or correlationId observed from 2+ distinct public IPs or conflicting OS families (e.g., iOS shifting to Windows) — classic AiTM cookie theft.',
      fpNote: 'Corporate split-tunnel VPN failover or dual-stack proxy transitions.',
      remediation: 'Revoke all refresh tokens immediately (Revoke-MgUserSignInSession), reset password, and check MFA methods.',
      kql: 'SigninLogs | summarize IPs=dcount(IPAddress), UAs=make_set(UserAgent) by SessionId | where IPs >= 2',
      guide: 'hunting-sneaky-2fa-reverse-proxy-entra-logs' },
    { id: 'AV-045', pack: 'entra', severity: 'high', mitre: 'T1078.004', tactic: 'Initial Access', sources: ['Entra Sign-In'],
      title: 'Cross-Tenant B2B Guest Sign-In Risk',
      description: 'Sign-in carrying crossTenantAccessType (b2bCollaboration/b2bDirectConnect) with risk, CA failure, or foreign IP.',
      fpNote: 'Trusted partner users accessing shared Teams/SharePoint resources.',
      remediation: 'Audit external partner tenant trust settings and guest permissions in affected sites.',
      kql: 'SigninLogs | where isnotempty(CrossTenantAccessType) and (RiskLevelDuringSignIn in ("high","medium") or ConditionalAccessStatus == "failure")',
      guide: 'crosstenantaccesstype-b2b-sign-in-forensics' },
    { id: 'AV-046', pack: 'entra', severity: 'medium', mitre: 'T1550.001', tactic: 'Defense Evasion', sources: ['Entra Sign-In'],
      title: 'Conditional Access Not Applied (Coverage Gap)',
      description: 'Successful external sign-in logged conditionalAccessStatus=notApplied, indicating CA policies skipped the user, app, or protocol.',
      fpNote: 'Tenants using Security Defaults instead of Conditional Access, or break-glass tests.',
      remediation: 'Review CA policy scoping and exclude only documented emergency access accounts.',
      kql: 'SigninLogs | where ConditionalAccessStatus == "notApplied" and ResultType == "0"',
      guide: 'conditional-access-status-failure-success-notapplied-forensic-guide' },

    // === OAUTH, APPS & DIRECTORY PERSISTENCE (16: AV-047..AV-062) ===
    { id: 'AV-047', pack: 'oauth', severity: 'high', mitre: 'T1098.001', tactic: 'Persistence', sources: ['Entra Audit'],
      title: 'App Registration Created (Add application)',
      description: 'New App Registration blueprint created in Entra ID; verify initiator before credentials or API scopes are attached.',
      fpNote: 'Developers registering approved internal SaaS or CI/CD applications.',
      remediation: 'Check signInAudience (single vs multi-tenant) and verify owner approval.',
      kql: 'AuditLogs | where OperationName == "Add application"',
      guide: 'add-application-entra-audit-log-forensics' },
    { id: 'AV-048', pack: 'oauth', severity: 'high', mitre: 'T1098.001', tactic: 'Persistence', sources: ['Entra Audit'],
      title: 'App Redirect URI or Config Modified (Update application)',
      description: 'Update application changed redirect URIs, signInAudience, or manifest settings—potential OAuth authorization-code hijacking.',
      fpNote: 'Normal SSO deployment URL updates.',
      remediation: 'Compare ModifiedProperties OldValue vs NewValue for unknown external Reply URLs.',
      kql: 'AuditLogs | where OperationName == "Update application"',
      guide: 'update-application-redirect-uri-hijacking' },
    { id: 'AV-049', pack: 'oauth', severity: 'medium', mitre: 'T1070', tactic: 'Defense Evasion', sources: ['Entra Audit'],
      title: 'App Deleted or Secret Removed (Cleanup Indicator)',
      description: 'Delete application or Remove service principal credentials executed—can indicate attacker erasing persistence after collection.',
      fpNote: 'Routine hygiene retiring expired app secrets or decommissioned apps.',
      remediation: 'Review prior sign-ins and audit actions tied to that appId before deletion.',
      kql: 'AuditLogs | where OperationName in ("Delete application","Remove service principal credentials")',
      guide: 'delete-application-defense-evasion-entra' },
    { id: 'AV-050', pack: 'oauth', severity: 'critical', mitre: 'T1098.001', tactic: 'Persistence', sources: ['Entra Audit'],
      title: 'Application or Service Principal Owner Added',
      description: 'Add owner to application/service principal grants full rights to mint new client secrets and abuse assigned API permissions.',
      fpNote: 'Transferring ownership to a new engineering lead.',
      remediation: 'Confirm change ticket and inspect owners list for compromised or non-admin identities.',
      kql: 'AuditLogs | where OperationName in ("Add owner to application","Add owner to service principal")',
      guide: 'add-owner-to-application-hijacking-entra' },
    { id: 'AV-051', pack: 'oauth', severity: 'high', mitre: 'T1098', tactic: 'Persistence', sources: ['Entra Audit'],
      title: 'Service Principal Flags Modified',
      description: 'Update service principal altered accountEnabled, appRoleAssignmentRequired, or tags on an Enterprise Application.',
      fpNote: 'Enabling/disabling SSO apps during IT onboarding.',
      remediation: 'Check ModifiedProperties to confirm disabled or restricted apps were not quietly re-enabled.',
      kql: 'AuditLogs | where OperationName == "Update service principal"',
      guide: 'update-service-principal-tampering-forensics' },
    { id: 'AV-052', pack: 'oauth', severity: 'critical', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Entra Audit'],
      title: 'Conditional Access Policy Created, Edited, or Deleted',
      description: 'Add, Update, or Delete conditional access policy altered tenant MFA, geo-blocking, or device compliance enforcement.',
      fpNote: 'Approved IAM policy rollout or Report-Only testing.',
      remediation: 'Compare ModifiedProperties JSON immediately; restore deleted/weakened enforcement controls.',
      kql: 'AuditLogs | where OperationName in ("Add conditional access policy","Update conditional access policy","Delete conditional access policy")',
      guide: 'update-conditional-access-policy-weakening' },
    { id: 'AV-053', pack: 'oauth', severity: 'critical', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Entra Audit'],
      title: 'Named Location / Trusted IP Modified',
      description: 'Add, Update, or Delete named location—attackers whitelist their own VPS/proxy IPs to bypass MFA and geo-blocks.',
      fpNote: 'Adding a new office branch public IP range.',
      remediation: 'Audit newly added CIDR ranges and countries against corporate network inventory.',
      kql: 'AuditLogs | where OperationName in ("Add named location","Update named location","Delete named location")',
      guide: 'add-named-location-trusted-ip-bypass-entra' },
    { id: 'AV-054', pack: 'oauth', severity: 'high', mitre: 'T1098', tactic: 'Defense Evasion', sources: ['Entra Audit'],
      title: 'Tenant Authorization Policy Drift',
      description: 'Update authorization policy altered default user consent, guest invite permissions, or Entra portal access flags.',
      fpNote: 'Deliberate hardening or consent workflow adjustments.',
      remediation: 'Verify defaultUserRolePermissions did not loosen app creation or user consent settings.',
      kql: 'AuditLogs | where OperationName == "Update authorization policy"',
      guide: 'update-authorization-policy-consent-drift' },
    { id: 'AV-055', pack: 'oauth', severity: 'high', mitre: 'T1199', tactic: 'Persistence', sources: ['Entra Audit'],
      title: 'Cross-Tenant Access Policy Modified',
      description: 'Update cross-tenant access policy altered B2B inbound/outbound trust (including automatic MFA/device trust claims).',
      fpNote: 'Approved partner federation setup.',
      remediation: 'Confirm external tenant GUIDs and disable unintended trust of external MFA claims.',
      kql: 'AuditLogs | where OperationName == "Update cross-tenant access policy"',
      guide: 'update-cross-tenant-access-policy-abuse' },
    { id: 'AV-056', pack: 'oauth', severity: 'high', mitre: 'T1556', tactic: 'Defense Evasion', sources: ['Entra Audit'],
      title: 'Authentication Strengths Policy Modified',
      description: 'Update authentication strengths potentially downgraded phishing-resistant MFA requirements to weaker methods.',
      fpNote: 'Scheduled migration toward FIDO2/Passkeys.',
      remediation: 'Audit AllowedCombinations for newly permitted SMS/voice/password fallbacks.',
      kql: 'AuditLogs | where OperationName == "Update authentication strengths"',
      guide: 'update-authentication-strengths-downgrade' },
    { id: 'AV-057', pack: 'oauth', severity: 'critical', mitre: 'T1484.002', tactic: 'Persistence', sources: ['Entra Audit', 'Purview UAL'],
      title: 'Federation / Domain Trust Modified (Golden SAML Risk)',
      description: 'Add identity provider, Verify domain, or Set domain authentication modified tenant federation or token-signing trust.',
      fpNote: 'Planned AD FS/Okta migration or certificate rotation.',
      remediation: 'Verify certificate thumbprints and IssuerUri against authorized IdP records immediately.',
      kql: 'AuditLogs | where OperationName in ("Add identity provider","Set domain authentication","Verify domain","Set-MsolDomainAuthentication")',
      guide: 'set-domain-authentication-saml-downgrade' },
    { id: 'AV-058', pack: 'oauth', severity: 'high', mitre: 'T1098', tactic: 'Privilege Escalation', sources: ['Entra Audit'],
      title: 'Group Membership or Dynamic Rule Modified',
      description: 'Add member to group or Update dynamic group rule may silently grant role-assignable group, CA exclusion, or licensing privileges.',
      fpNote: 'Very common routine IAM activity—prioritize role-assignable or CA-exclusion groups.',
      remediation: 'Inspect target group displayName and rule expression for broad wildcard matches.',
      kql: 'AuditLogs | where OperationName in ("Add member to group","Update dynamic group rule")',
      guide: 'update-dynamic-group-rule-abuse-entra-logs' },
    { id: 'AV-059', pack: 'oauth', severity: 'medium', mitre: 'T1136.003', tactic: 'Persistence', sources: ['Entra Audit'],
      title: 'B2B External Guest Invited or Redeemed',
      description: 'Invite external user or Redeem external user invite established external directory identity.',
      fpNote: 'Normal vendor, client, or contractor collaboration.',
      remediation: 'Inspect invited email domain (flag personal webmail domains) and assigned group/role scope.',
      kql: 'AuditLogs | where OperationName in ("Invite external user","Redeem external user invite")',
      guide: 'invite-external-user-b2b-persistence-entra' },
    { id: 'AV-060', pack: 'oauth', severity: 'high', mitre: 'T1078.004', tactic: 'Persistence', sources: ['Entra Audit'],
      title: 'Dormant or Deleted Account Re-Enabled / Restored',
      description: 'Enable account or Restore user reactivated a disabled or soft-deleted identity.',
      fpNote: 'Rehires or returning contractors verified via HR ticket.',
      remediation: 'Verify HR authorization and require fresh MFA registration and password reset.',
      kql: 'AuditLogs | where OperationName in ("Enable account","Restore user")',
      guide: 'disable-enable-account-dormant-abuse-logs' },
    { id: 'AV-061', pack: 'oauth', severity: 'critical', mitre: 'T1528', tactic: 'Privilege Escalation', sources: ['Entra Audit', 'Purview UAL'],
      title: 'High-Risk Graph API Scope Granted',
      description: 'Consent or permission grant includes dangerous scopes (Mail.ReadWrite, Mail.Send, Files.ReadWrite.All, RoleManagement.ReadWrite.Directory, Directory.ReadWrite.All, etc.).',
      fpNote: 'Enterprise backup, DLP, or mail migration platforms explicitly approved by InfoSec.',
      remediation: 'Verify tenant-wide admin approval; revoke unapproved OAuth2PermissionGrants or AppRoleAssignments.',
      kql: 'AuditLogs | where OperationName in ("Consent to application","Add delegated permission grant","Add OAuth2PermissionGrant","Add app role assignment to service principal") | where TargetResources has_any ("Mail.ReadWrite","Mail.Send","Files.ReadWrite.All","RoleManagement.ReadWrite.Directory","Application.ReadWrite.All")',
      guide: 'mail-readwrite-oauth-scope-abuse-detection' },
    { id: 'AV-062', pack: 'oauth', severity: 'high', mitre: 'T1098.005', tactic: 'Persistence', sources: ['Entra Audit'],
      title: 'Entra Device Joined or Compliance Spoofed',
      description: 'Add device or Update device altered join ownership/compliance state—can unlock device-gated CA policies or PRT persistence.',
      fpNote: 'Standard Autopilot/Intune corporate laptop enrollments.',
      remediation: 'Check device trustType, initiator IP, and Intune serial-number inventory.',
      kql: 'AuditLogs | where OperationName in ("Add device","Update device")',
      guide: 'add-device-entra-join-persistence-forensics' },

    // === SHAREPOINT, ONEDRIVE & TEAMS (13: AV-063..AV-075) ===
    { id: 'AV-063', pack: 'collab', severity: 'critical', mitre: 'T1485', tactic: 'Impact', sources: ['Purview UAL'],
      title: 'SharePoint / OneDrive Mass File Deletion Burst',
      description: '5+ FileDeleted / RecycleBin purge events by a single actor—indicates cloud sabotage, insider wiping, or ransomware cleanup.',
      fpNote: 'Site owners archiving old project folders or IT migration cleanups.',
      remediation: 'Freeze actor sessions and verify Recoverable Items / First & Second Stage Recycle Bin restoration.',
      kql: 'OfficeActivity | where Operation in ("FileDeleted","FileDeletedFirstStageRecycleBin","FileDeletedSecondStageRecycleBin") | summarize Del=count() by UserId | where Del >= 5',
      guide: 'filedeleted-sharepoint-mass-deletion-logs' },
    { id: 'AV-064', pack: 'collab', severity: 'critical', mitre: 'T1486', tactic: 'Impact', sources: ['Purview UAL'],
      title: 'Ransomware File Extension Rename Detected',
      description: 'FileRenamed event appended a known ransomware extension (.locked, .encrypted, .enc, .lockbit, .akira, etc.) inside SharePoint/OneDrive.',
      fpNote: 'Security testing or benign GPG .enc backup scripts.',
      remediation: 'Isolate syncing endpoint (DeviceId/ClientIP) immediately and leverage SharePoint version history restore.',
      kql: 'OfficeActivity | where Operation == "FileRenamed" and DestinationFileName matches regex @"\.(locked|encrypted|enc|crypt|lockbit|akira)$"',
      guide: 'filerenamed-sharepoint-ransomware-detection' },
    { id: 'AV-065', pack: 'collab', severity: 'medium', mitre: 'T1074', tactic: 'Collection', sources: ['Purview UAL'],
      title: 'Bulk File Staging (FileMoved / FileCopied >= 5)',
      description: '5+ FileMoved or FileCopied events by one actor—often used to stage sensitive files into an externally shared folder.',
      fpNote: 'Legitimate SharePoint library reorganization.',
      remediation: 'Verify DestinationRelativeUrl is not externally shared or personal OneDrive staging.',
      kql: 'OfficeActivity | where Operation in ("FileMoved","FileCopied") | summarize Ops=count() by UserId | where Ops >= 5',
      guide: 'filemoved-sharepoint-staging-exfil-logs' },
    { id: 'AV-066', pack: 'collab', severity: 'hunting', mitre: 'T1213', tactic: 'Collection', sources: ['Purview UAL'],
      title: 'SharePoint Recon Spike (FileAccessedExtended / Previewed)',
      description: 'High-volume file previews/extended reads (5+ per actor) indicating silent browsing of corporate repositories.',
      fpNote: 'Normal document discovery during project onboarding.',
      remediation: 'Filter to sensitive sites (HR/Finance/M&A) and correlate with unfamiliar ASNs.',
      kql: 'OfficeActivity | where Operation in ("FileAccessedExtended","FilePreviewed") | summarize Views=count() by UserId | where Views >= 5',
      guide: 'fileaccessedextended-appcontext-forensics' },
    { id: 'AV-067', pack: 'collab', severity: 'high', mitre: 'T1567', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'SharePoint Sharing Policy Weakened / Anonymous Link Updated',
      description: 'SharingPolicyChanged or AnonymousLinkUpdated broadened tenant or site external sharing permissions.',
      fpNote: 'Approved collaboration rollout for a partner project site.',
      remediation: 'Revert overly permissive external sharing levels and expire anonymous links.',
      kql: 'OfficeActivity | where Operation in ("SharingPolicyChanged","AnonymousLinkUpdated")',
      guide: 'sharingpolicychanged-tenant-exposure-audit' },
    { id: 'AV-068', pack: 'collab', severity: 'high', mitre: 'T1098', tactic: 'Persistence', sources: ['Purview UAL'],
      title: 'Shadow Site Created or SiteCollectionAdmin Added',
      description: 'SiteCollectionCreated or SiteCollectionAdminAdded altered SharePoint ownership or created unmonitored staging sites.',
      fpNote: 'New Teams provisioning or IT SharePoint site management.',
      remediation: 'Audit site owners and external sharing settings on newly created collections.',
      kql: 'OfficeActivity | where Operation in ("SiteCollectionCreated","SiteCollectionAdminAdded")',
      guide: 'sitecollectionadminadded-escalation-hunting' },
    { id: 'AV-069', pack: 'collab', severity: 'medium', mitre: 'T1566', tactic: 'Initial Access', sources: ['Purview UAL'],
      title: 'External Sharing Invitation Created or Accepted',
      description: 'SharingInvitationCreated or SharingInvitationAccepted extended file access to external email identities.',
      fpNote: 'Daily B2B document collaboration.',
      remediation: 'Spot-check recipient domains for lookalikes or free webmail accounts.',
      kql: 'OfficeActivity | where Operation in ("SharingInvitationCreated","SharingInvitationAccepted")',
      guide: 'sharinginvitationcreated-guest-phishing-ual' },
    { id: 'AV-070', pack: 'collab', severity: 'high', mitre: 'T1530', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'Unauthenticated Anonymous Link Used (Download)',
      description: 'AnonymousLinkUsed recorded access to a SharePoint/OneDrive resource without authenticated identity.',
      fpNote: 'Publicly distributed marketing brochures or external event docs.',
      remediation: 'Identify ObjectId and ClientIP; revoke anonymous link if asset is confidential.',
      kql: 'OfficeActivity | where Operation == "AnonymousLinkUsed"',
      guide: 'anonymouslinkused-unauthenticated-access' },
    { id: 'AV-071', pack: 'collab', severity: 'high', mitre: 'T1098', tactic: 'Persistence', sources: ['Purview UAL'],
      title: 'Teams External Guest Added or Role Escalated',
      description: 'Teams MemberAdded (guest/external) or MemberRoleChanged (owner escalation) broadened collaboration access.',
      fpNote: 'Authorized external project collaborators.',
      remediation: 'Confirm Team owner authorization and review guest file access.',
      kql: 'OfficeActivity | where Workload == "MicrosoftTeams" and Operation in ("MemberAdded","MemberRoleChanged")',
      guide: 'teams-memberadded-external-guest-hunting' },
    { id: 'AV-072', pack: 'collab', severity: 'high', mitre: 'T1098.001', tactic: 'Persistence', sources: ['Purview UAL'],
      title: 'Teams App, Bot, or Phishing Tab Installed',
      description: 'AppInstalled, BotAddedToTeam, or TabAdded inserted third-party automation or embedded web tabs into a Team channel.',
      fpNote: 'Approved productivity apps (Planner, Jira, Polly) from org catalog.',
      remediation: 'Inspect AppId/Tab URLs for phishing hosts or excessive channel read scopes.',
      kql: 'OfficeActivity | where Workload == "MicrosoftTeams" and Operation in ("AppInstalled","BotAddedToTeam","TabAdded")',
      guide: 'teams-botaddedtoteam-persistence-hunting' },
    { id: 'AV-073', pack: 'collab', severity: 'high', mitre: 'T1485', tactic: 'Impact', sources: ['Purview UAL'],
      title: 'Teams Team or Channel Deleted',
      description: 'TeamDeleted or ChannelDeleted removed collaboration history and potentially linked SharePoint evidence.',
      fpNote: 'End-of-project workspace lifecycle archiving.',
      remediation: 'Confirm retention hold preserved channel messages and underlying SharePoint site.',
      kql: 'OfficeActivity | where Workload == "MicrosoftTeams" and Operation in ("TeamDeleted","ChannelDeleted")',
      guide: 'teams-teamdeleted-evidence-destruction-ual' },
    { id: 'AV-074', pack: 'collab', severity: 'high', mitre: 'T1566', tactic: 'Initial Access', sources: ['Purview UAL'],
      title: 'Teams External Federation Policy Modified',
      description: 'TenantFederationSettings or Teams external access policy changed allowed/blocked external domains.',
      fpNote: 'IT configuring approved B2B partner chat allowlists.',
      remediation: 'Check AllowedDomains/BlockedDomains and disable open federation if unsolicited Teams phishing occurs.',
      kql: 'OfficeActivity | where Workload == "MicrosoftTeams" and Operation has_any ("Federation","ExternalAccess")',
      guide: 'teams-external-federation-policy-changes' },
    { id: 'AV-075', pack: 'collab', severity: 'medium', mitre: 'T1567.002', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'OneDrive Bulk Sync Upload Anomaly',
      description: 'FileSyncUploadedFull burst (5+ events) or suspicious client sync activity uploading staged files to OneDrive.',
      fpNote: 'Normal laptop OneDrive Known Folder Move initial sync.',
      remediation: 'Verify DeviceId and check for encrypted archives or staging artifacts.',
      kql: 'OfficeActivity | where Operation == "FileSyncUploadedFull" | summarize Up=count() by UserId | where Up >= 5',
      guide: 'filesyncuploadedfull-onedrive-sync-forensics' },

    // === PURVIEW DLP, LABELS, HOLDS & eDISCOVERY (9: AV-076..AV-084) ===
    { id: 'AV-076', pack: 'purview', severity: 'high', mitre: 'T1567', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'DLP Policy Rule Override (DLPRuleUndo)',
      description: 'User bypassed a Microsoft Purview Data Loss Prevention policy warning via override/justification.',
      fpNote: 'Legitimate business exception with valid justification documented.',
      remediation: 'Review override justification text, matched Sensitive Information Type, and external recipient.',
      kql: 'OfficeActivity | where Operation == "DLPRuleUndo"',
      guide: 'purview-dlp-rule-undo-override-hunting' },
    { id: 'AV-077', pack: 'purview', severity: 'medium', mitre: 'T1530', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'DLP Rule Match (Sensitive Data Movement)',
      description: 'DLPRuleMatch fired on Exchange, SharePoint, Teams, or Endpoint activity involving regulated/confidential data.',
      fpNote: 'Policy testing in Audit/Simulation mode.',
      remediation: 'Inspect matched policy name, action taken (Block vs Notify), and destination target.',
      kql: 'OfficeActivity | where Operation == "DLPRuleMatch"',
      guide: 'purview-dlp-rule-match-forensic-analysis' },
    { id: 'AV-078', pack: 'purview', severity: 'high', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Sensitivity Label Removed or Downgraded',
      description: 'SensitivityLabelRemoved, LabelDowngraded, or FileSensitivityLabelChanged stripped protection or encryption from sensitive files.',
      fpNote: 'Approved declassification prior to public release.',
      remediation: 'Review justification, old vs new label GUID, and subsequent external sharing events.',
      kql: 'OfficeActivity | where Operation in ("SensitivityLabelRemoved","LabelDowngraded","FileSensitivityLabelChanged")',
      guide: 'purview-sensitivity-label-removed-hunting' },
    { id: 'AV-079', pack: 'purview', severity: 'critical', mitre: 'T1552', tactic: 'Credential Access', sources: ['Purview UAL'],
      title: 'AIP / MIP SuperUserAccess Privileged Decryption',
      description: 'SuperUserAccess granted privileged decryption of Rights-Protected (RMS/Purview) content bypassing normal owner permissions.',
      fpNote: 'Authorized eDiscovery, DLP scanning, or IT recovery service accounts.',
      remediation: 'Validate calling user/app is an approved Super User and inspect decrypted document list.',
      kql: 'OfficeActivity | where Operation == "SuperUserAccess"',
      guide: 'mip-superuseraccess-decryption-audit-logs' },
    { id: 'AV-080', pack: 'purview', severity: 'critical', mitre: 'T1490', tactic: 'Impact', sources: ['Purview UAL'],
      title: 'Litigation Hold Disabled or Weakened',
      description: 'Set-Mailbox modified LitigationHoldEnabled to False or shortened LitigationHoldDuration—risk of irreversible purge.',
      fpNote: 'Approved legal hold release following matter closure.',
      remediation: 'Restore Litigation Hold immediately if unauthorized and inspect HardDelete events.',
      kql: 'OfficeActivity | where Operation == "Set-Mailbox" and Parameters has "LitigationHoldEnabled" and Parameters has "False"',
      guide: 'exchange-litigation-hold-tampering-logs' },
    { id: 'AV-081', pack: 'purview', severity: 'critical', mitre: 'T1490', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Retention Policy or Label Deleted / Weakened',
      description: 'Remove-RetentionCompliancePolicy, Set-RetentionCompliancePolicy, or RetentionLabel removal weakened preservation controls.',
      fpNote: 'Authorized Purview Data Lifecycle policy consolidation.',
      remediation: 'Verify Preservation Lock status and confirm legal approval for policy removal.',
      kql: 'OfficeActivity | where Operation has_any ("RetentionCompliancePolicy","RetentionLabel")',
      guide: 'purview-retention-policy-deletion-hunting' },
    { id: 'AV-082', pack: 'purview', severity: 'critical', mitre: 'T1562.008', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Unified Audit Log Retention Policy Tampered',
      description: 'New/Set/Remove-UnifiedAuditLogRetentionPolicy shortened or deleted Purview Audit log retention windows.',
      fpNote: 'Rare; typically touched only during initial Purview Audit Premium rollout.',
      remediation: 'Restore required retention duration immediately and audit initiator session.',
      kql: 'OfficeActivity | where Operation has "UnifiedAuditLogRetentionPolicy"',
      guide: 'remove-unifiedauditlogretentionpolicy-ual' },
    { id: 'AV-083', pack: 'purview', severity: 'high', mitre: 'T1114.002', tactic: 'Collection', sources: ['Purview UAL'],
      title: 'Covert eDiscovery Case or Compliance Search',
      description: 'New-ComplianceCase, Set-ComplianceCase, New-ComplianceSearch, or Start-ComplianceSearch initiated—allows silent tenant-wide mail reading.',
      fpNote: 'Authorized HR or Legal eDiscovery investigations.',
      remediation: 'Verify initiator holds legitimate case authorization; inspect search ContentMatchQuery.',
      kql: 'OfficeActivity | where Operation in ("New-ComplianceCase","Set-ComplianceCase","New-ComplianceSearch","Start-ComplianceSearch")',
      guide: 'new-compliancesearch-covert-recon-logs' },
    { id: 'AV-084', pack: 'purview', severity: 'high', mitre: 'T1070', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Compliance Search Removed (Cover-Up Indicator)',
      description: 'Remove-ComplianceSearch deleted a Purview search object, potentially obscuring prior covert recon or purge actions.',
      fpNote: 'Routine hygiene deleting closed eDiscovery searches.',
      remediation: 'Recover search query parameters from earlier New-ComplianceSearch logs.',
      kql: 'OfficeActivity | where Operation == "Remove-ComplianceSearch"',
      guide: 'remove-compliancesearch-coverup-hunting' },

    // === POWER PLATFORM, POWER BI, FORMS & COPILOT (6: AV-085..AV-090) ===
    { id: 'AV-085', pack: 'power', severity: 'high', mitre: 'T1053', tactic: 'Persistence', sources: ['Purview UAL'],
      title: 'Power Automate Flow or Connection Created',
      description: 'CreateFlow, EditFlow, or CreateConnection established automation that can exfiltrate emails or SharePoint files over webhooks without Inbox Rules.',
      fpNote: 'Standard citizen-developer workflow automation.',
      remediation: 'Inspect flow triggers and connectors (flag HTTP, SMTP, external cloud storage, or Gmail connectors).',
      kql: 'OfficeActivity | where Operation in ("CreateFlow","EditFlow","CreateConnection")',
      guide: 'power-automate-createflow-audit-logs' },
    { id: 'AV-086', pack: 'power', severity: 'medium', mitre: 'T1070', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Power Automate Flow Deleted',
      description: 'DeleteFlow removed a cloud automation flow—correlate against earlier CreateFlow webhook abuse.',
      fpNote: 'Developer retiring test flows.',
      remediation: 'Inspect prior flow runs and external HTTP destinations if initiator is under investigation.',
      kql: 'OfficeActivity | where Operation == "DeleteFlow"',
      guide: 'power-automate-deleteflow-audit-logs' },
    { id: 'AV-087', pack: 'power', severity: 'high', mitre: 'T1530', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'Power BI Bulk Report / Dataset Export',
      description: 'ExportReport, DownloadReport, or ExportDataset extracted structured BI data out of Microsoft Fabric/Power BI.',
      fpNote: 'Finance/exec monthly report PDF/Excel exports.',
      remediation: 'Check burst frequency, IP/ASN, and report sensitivity classification.',
      kql: 'OfficeActivity | where Operation in ("ExportReport","DownloadReport","ExportDataset")',
      guide: 'power-bi-exportreport-exfil-forensics' },
    { id: 'AV-088', pack: 'power', severity: 'critical', mitre: 'T1567', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'Power BI PublishToWeb or External Dashboard Share',
      description: 'PublishToWeb exposes BI reports anonymously on the public internet; ShareDashboard leaks access externally.',
      fpNote: 'Approved public civic/investor dashboards.',
      remediation: 'Revoke embed codes immediately in Power BI Admin Portal > Embed Codes.',
      kql: 'OfficeActivity | where Operation in ("PublishToWeb","ShareDashboard")',
      guide: 'power-bi-publishtoweb-exposure-hunting' },
    { id: 'AV-089', pack: 'power', severity: 'medium', mitre: 'T1566', tactic: 'Initial Access', sources: ['Purview UAL'],
      title: 'Microsoft Forms Phishing Keyword Lure Risk',
      description: 'CreateForm or UpdateForm title/content contains credential-harvesting terms (password, login, MFA, payroll, urgent, DocuSign).',
      fpNote: 'IT security surveys or legitimate HR feedback forms.',
      remediation: 'Preview form fields for password inputs and disable external anonymous sharing if malicious.',
      kql: 'OfficeActivity | where Operation in ("CreateForm","UpdateForm")',
      guide: 'microsoft-forms-phishing-audit-logs' },
    { id: 'AV-090', pack: 'power', severity: 'hunting', mitre: 'T1213', tactic: 'Collection', sources: ['Purview UAL'],
      title: 'CopilotInteraction Sensitive-Resource Burst',
      description: 'Microsoft 365 Copilot prompt interaction telemetry—high-signal hunting pivot for rapid summarization/collection of sensitive files.',
      fpNote: 'Normal daily Copilot adoption; focus on compromised or departing users.',
      remediation: 'Inspect AccessedResources array inside AuditData for sensitive SharePoint/mail items.',
      kql: 'OfficeActivity | where Operation == "CopilotInteraction"',
      guide: 'copilotinteraction-purview-audit-logs' },

    // === DEFENDER XDR ADVANCED HUNTING TABLES (10: AV-091..AV-100) ===
    { id: 'AV-091', pack: 'xdr', severity: 'high', mitre: 'T1566', tactic: 'Initial Access', sources: ['Defender XDR'],
      title: 'XDR Email Delivered With Threat / Phish Verdict',
      description: 'EmailEvents row shows DeliveryAction=Delivered alongside Phish, Malware, or HighConfPhish ThreatTypes.',
      fpNote: 'Override via Tenant Allow/Block List or simulation campaigns.',
      remediation: 'Purge message via ZAP/remediation action and hunt UrlClickEvents for same NetworkMessageId.',
      kql: 'EmailEvents | where DeliveryAction == "Delivered" and ThreatTypes has_any ("Phish","Malware","Spam")',
      guide: 'defender-emailevents-phishing-bec-kql' },
    { id: 'AV-092', pack: 'xdr', severity: 'high', mitre: 'T1566.002', tactic: 'Initial Access', sources: ['Defender XDR'],
      title: 'XDR Email Auth Failure (SPF/DKIM/DMARC Spoof)',
      description: 'EmailEvents AuthenticationDetails indicates SPF, DKIM, or DMARC failure on an inbound message—potential domain spoofing/BEC.',
      fpNote: 'Misconfigured third-party marketing senders or mail forwarders.',
      remediation: 'Inspect SenderFromAddress vs SenderMailFromDomain and block spoofed senders.',
      kql: 'EmailEvents | where EmailDirection == "Inbound" and AuthenticationDetails has_any ("fail","softfail")',
      guide: 'defender-emailevents-spf-dkim-dmarc-kql' },
    { id: 'AV-093', pack: 'xdr', severity: 'critical', mitre: 'T1204', tactic: 'Execution', sources: ['Defender XDR'],
      title: 'XDR Safe Links Malicious Click Allowed',
      description: 'UrlClickEvents logged ActionType=ClickAllowed on a URL flagged Phish/Malware or IsClickedThrough=True.',
      fpNote: 'Security analyst intentionally visiting URL inside isolated sandbox.',
      remediation: 'Immediately check SigninLogs for victim UPN within +/-30 minutes and revoke tokens.',
      kql: 'UrlClickEvents | where ActionType == "ClickAllowed" and (ThreatTypes has_any ("Phish","Malware") or IsClickedThrough == true)',
      guide: 'defender-urlclickevents-safelinks-kql' },
    { id: 'AV-094', pack: 'xdr', severity: 'high', mitre: 'T1566.001', tactic: 'Initial Access', sources: ['Defender XDR'],
      title: 'XDR Risky Attachment File Extension Detected',
      description: 'EmailAttachmentInfo contains high-risk delivery extensions (.iso, .lnk, .hta, .one, .svg, .js, .ps1, .html smuggling, .zip, etc.).',
      fpNote: 'Legitimate developer archives or internal HTML reports.',
      remediation: 'Pivot on SHA256 across DeviceFileEvents and quarantine matching messages.',
      kql: 'EmailAttachmentInfo | where FileName matches regex @"\.(iso|vhd|lnk|js|vbs|hta|ps1|bat|one|html|htm|svg)$"',
      guide: 'defender-emailattachmentinfo-malware-kql' },
    { id: 'AV-095', pack: 'xdr', severity: 'medium', mitre: 'T1566', tactic: 'Initial Access', sources: ['Defender XDR'],
      title: 'XDR ZAP Post-Delivery Action Failed / Pending',
      description: 'EmailPostDeliveryEvents shows malicious mail remained delivered or ZAP soft-delete failed after detonation.',
      fpNote: 'Already moved by user or mailbox on retention lock.',
      remediation: 'Manually purge NetworkMessageId via Content Search / Explorer remediation.',
      kql: 'EmailPostDeliveryEvents | where ActionResult != "Success" or ActionType has "ZAP"',
      guide: 'defender-emailpostdeliveryevents-zap-kql' },
    { id: 'AV-096', pack: 'xdr', severity: 'high', mitre: 'T1566.002', tactic: 'Initial Access', sources: ['Defender XDR'],
      title: 'XDR EmailUrlInfo Phishing Redirect / IP-Literal URL',
      description: 'EmailUrlInfo contains bare IP-literal URLs or suspicious UrlLocation redirect patterns.',
      fpNote: 'Internal lab notifications linking to private RFC 1918 hosts.',
      remediation: 'Submit URL to threat intel / Defender portal and inspect recipient click events.',
      kql: 'EmailUrlInfo | where Url matches regex @"^https?://\d+\.\d+\.\d+\.\d+"',
      guide: 'defender-emailurlinfo-phishing-url-kql' },
    { id: 'AV-097', pack: 'xdr', severity: 'medium', mitre: 'T1078.004', tactic: 'Defense Evasion', sources: ['Defender XDR'],
      title: 'XDR CloudAppEvents High-Risk SaaS Activity',
      description: 'CloudAppEvents flagged suspicious/risky cloud action across M365, Azure, or connected third-party SaaS apps.',
      fpNote: 'Authorized admin scripts running from cloud shells.',
      remediation: 'Correlate RawEventData, AccountObjectId, and ISP/CountryCode with Entra Sign-Ins.',
      kql: 'CloudAppEvents | where ActionType has_any ("InboxRule","Anonymous","OAuth","Role","Download")',
      guide: 'defender-cloudappevents-m365-hunting-kql' },
    { id: 'AV-098', pack: 'xdr', severity: 'high', mitre: 'T1110', tactic: 'Credential Access', sources: ['Defender XDR'],
      title: 'XDR IdentityLogonEvents Failed / Suspicious Auth',
      description: 'IdentityLogonEvents recorded failed Kerberos/NTLM/LDAP or Entra logon anomalies with attacker failure reasons.',
      fpNote: 'Service accounts rotating passwords or expired workstation machine passwords.',
      remediation: 'Inspect LogonType, Protocol, DeviceName, and FailureReason for brute-force patterns.',
      kql: 'IdentityLogonEvents | where ActionType == "LogonFailed"',
      guide: 'defender-identitylogonevents-hunting-kql' },
    { id: 'AV-099', pack: 'xdr', severity: 'high', mitre: 'T1098', tactic: 'Persistence', sources: ['Defender XDR'],
      title: 'XDR IdentityDirectoryEvents Sensitive AD/Sync Edit',
      description: 'IdentityDirectoryEvents recorded password reset, group membership, SPN, or AD-to-Entra sync modification.',
      fpNote: 'Authorized helpdesk or MIM/Entra Connect provisioning.',
      remediation: 'Verify TargetAccount and Actor against change control tickets.',
      kql: 'IdentityDirectoryEvents | where ActionType has_any ("Password","Group","Account","SPN","Replication")',
      guide: 'defender-identitydirectoryevents-kql' },
    { id: 'AV-100', pack: 'xdr', severity: 'medium', mitre: 'T1087', tactic: 'Discovery', sources: ['Defender XDR'],
      title: 'XDR Quarantine Release / Allowlist Modification',
      description: 'Quarantined phishing/malware message released or Tenant Allow/Block List (TABL) entry altered.',
      fpNote: 'Verified false-positive release by SOC analyst.',
      remediation: 'Confirm released message sender authenticity and audit InitiatingUser.',
      kql: 'EmailPostDeliveryEvents | where ActionType == "Quarantine release"',
      guide: 'defender-quarantine-release-audit-kql' },

    // === MICROSOFT GRAPH ACTIVITY & INTUNE (8: AV-101..AV-108) ===
    { id: 'AV-101', pack: 'graph', severity: 'high', mitre: 'T1114.002', tactic: 'Collection', sources: ['Graph / Intune'],
      title: 'Graph API Mailbox Scraping (/me/messages Burst)',
      description: 'MicrosoftGraphActivityLogs recorded 3+ HTTP GET requests against /me/messages or /users/*/mailFolders—classic post-AiTM token scraping.',
      fpNote: 'Approved backup, eDiscovery, or CRM sync apps (filter by AppId).',
      remediation: 'Inspect AppId, UserAgent, and ClientIpAddress; revoke compromised session or service principal.',
      kql: 'MicrosoftGraphActivityLogs | where RequestMethod == "GET" and RequestUri has_any ("/messages","/mailFolders") | summarize Calls=count() by AppId, IpAddress | where Calls >= 3',
      guide: 'graph-activity-me-messages-scraping' },
    { id: 'AV-102', pack: 'graph', severity: 'high', mitre: 'T1530', tactic: 'Exfiltration', sources: ['Graph / Intune'],
      title: 'Graph API Drive / SharePoint Extraction',
      description: 'MicrosoftGraphActivityLogs accessed /drive, /drives, /sites/*/drive, or /shares/ endpoints—common in automated rclone/script exfil.',
      fpNote: 'Authorized SharePoint migration tools or DLP scanners.',
      remediation: 'Review ResponseSizeBytes and Scopes/Roles claims on the calling token.',
      kql: 'MicrosoftGraphActivityLogs | where RequestUri has_any ("/drive","/sites/","/shares/")',
      guide: 'graph-activity-sites-drive-exfil-hunt' },
    { id: 'AV-103', pack: 'graph', severity: 'critical', mitre: 'T1098.003', tactic: 'Privilege Escalation', sources: ['Graph / Intune'],
      title: 'Graph API Privileged Role / Policy Write',
      description: 'POST/PATCH/PUT/DELETE request in MicrosoftGraphActivityLogs against /roleManagement, /oauth2PermissionGrants, /applications, or /policies/conditionalAccess.',
      fpNote: 'Terraform / Entra ID IaC pipelines executing from approved runner IPs.',
      remediation: 'Correlate UniqueTokenIdentifier/ClientRequestId against Entra AuditLogs.',
      kql: 'MicrosoftGraphActivityLogs | where RequestMethod in ("POST","PATCH","PUT","DELETE") and RequestUri has_any ("roleManagement","oauth2PermissionGrants","applications","conditionalAccess")',
      guide: 'microsoft-graph-activity-logs-hunting' },
    { id: 'AV-104', pack: 'graph', severity: 'medium', mitre: 'T1087.004', tactic: 'Discovery', sources: ['Graph / Intune'],
      title: 'Graph API High-Signal Recon / 403 Permission Probing',
      description: 'HTTP 403/401 probing against privileged Graph endpoints (roles, apps, CA, messages) reveals attacker token permission enumeration.',
      fpNote: 'Misconfigured newly deployed apps missing consented scopes.',
      remediation: 'Group 403 hits by AppId/IpAddress to identify stolen tokens probing blast radius.',
      kql: 'MicrosoftGraphActivityLogs | where ResponseStatusCode in (401, 403) and RequestUri has_any ("messages","drive","roleManagement","conditionalAccess")',
      guide: 'microsoft-graph-activity-logs-hunting' },
    { id: 'AV-105', pack: 'graph', severity: 'critical', mitre: 'T1072', tactic: 'Execution', sources: ['Graph / Intune'],
      title: 'Intune Device Management / Remediation Script Push',
      description: 'Intune created, patched, or assigned a DeviceManagementScript or RemediationScript—enables mass endpoint code execution.',
      fpNote: 'Authorized endpoint engineering maintenance scripts.',
      remediation: 'Dump script content from Intune portal, validate author session, and pause assignment immediately.',
      kql: 'IntuneAuditLogs | where OperationName has_any ("DeviceManagementScript","DeviceHealthScript","Remediation")',
      guide: 'intune-devicemanagementscript-abuse-hunt' },
    { id: 'AV-106', pack: 'graph', severity: 'critical', mitre: 'T1552', tactic: 'Credential Access', sources: ['Graph / Intune'],
      title: 'Intune BitLocker Recovery Key or LAPS Password Read',
      description: 'Audit event recorded access to a device BitLocker recovery key or Windows LAPS local administrator password.',
      fpNote: 'Verified helpdesk recovery ticket after OS lock or reimage.',
      remediation: 'Rotate accessed LAPS password / BitLocker protector if requester lacks an active ITSM ticket.',
      kql: 'AuditLogs | where OperationName has_any ("BitLocker","LAPS","GetBitLockerKey","deviceLocalCredentials")',
      guide: 'intune-bitlocker-recovery-key-audit' },
    { id: 'AV-107', pack: 'graph', severity: 'high', mitre: 'T1485', tactic: 'Impact', sources: ['Graph / Intune'],
      title: 'Intune Remote Wipe, Retire, or Device Delete',
      description: 'Destructive Intune action (Wipe, Retire, Delete ManagedDevice, RemoteLock, ResetPasscode) issued against endpoints.',
      fpNote: 'Approved stolen-device response or employee offboarding.',
      remediation: 'Confirm device serial/owner with IT Operations before further bulk actions execute.',
      kql: 'IntuneAuditLogs | where OperationName has_any ("Wipe","Retire","Delete ManagedDevice","RemoteLock","ResetPasscode")',
      guide: 'intune-wipe-retire-device-audit-logs' },
    { id: 'AV-108', pack: 'graph', severity: 'high', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Graph / Intune'],
      title: 'Intune Compliance, Config, or RBAC Policy Tampering',
      description: 'Create/Patch/Delete of Intune DeviceCompliancePolicy, DeviceConfiguration, or RoleDefinition weakens endpoint trust gates.',
      fpNote: 'Scheduled MDM baseline updates.',
      remediation: 'Audit modified policies and verify RBAC scope tags were not broadened.',
      kql: 'IntuneAuditLogs | where OperationName has_any ("DeviceCompliancePolicy","DeviceConfiguration","RoleDefinition")',
      guide: 'intune-compliance-policy-tampering-logs' }
  ];

  const RULE_BY_ID = {};
  for (let i = 0; i < DETECTION_RULES.length; i++) {
    RULE_BY_ID[DETECTION_RULES[i].id] = DETECTION_RULES[i];
  }

  // Exact-operation dispatch index for fast evaluation on 50k+ rows
  const EXACT_OP_RULES = new Map();
  function mapOps(ops, ruleId) {
    for (let i = 0; i < ops.length; i++) {
      const k = ops[i].toLowerCase();
      if (!EXACT_OP_RULES.has(k)) EXACT_OP_RULES.set(k, []);
      EXACT_OP_RULES.get(k).push(ruleId);
    }
  }

  mapOps(['remove-inboxrule', 'disable-inboxrule'], 'AV-013');
  mapOps(['enable-inboxrule'], 'AV-014');
  mapOps(['remove-transportrule'], 'AV-015');
  mapOps(['new-outboundconnector', 'set-outboundconnector'], 'AV-016');
  mapOps(['new-inboundconnector', 'set-inboundconnector'], 'AV-017');
  mapOps(['set-casmailbox'], 'AV-018');
  mapOps(['set-organizationconfig'], 'AV-019');
  mapOps(['set-owamailboxpolicy'], 'AV-020');
  mapOps(['set-antiphishpolicy', 'set-malwarefilterpolicy'], 'AV-021');
  mapOps(['set-hostedcontentfilterpolicy'], 'AV-022');
  mapOps(['new-accepteddomain', 'set-accepteddomain', 'set-remotedomain'], 'AV-023');
  mapOps(['add-mailboxpermission', 'add-recipientpermission'], 'AV-024');
  mapOps(['remove-mailboxpermission', 'remove-recipientpermission'], 'AV-025');
  mapOps(['add-mailboxfolderpermission', 'set-mailboxfolderpermission', 'updatefolderpermissions'], 'AV-026');
  mapOps(['new-journalrule', 'set-journalrule'], 'AV-027');
  mapOps(['set-mailboxautoreplyconfiguration', 'set-mailboxjunkemailconfiguration'], 'AV-028');
  mapOps(['set-mailboxauditbypassassociation'], 'AV-029');
  mapOps(['add-rolegroupmember', 'new-managementroleassignment'], 'AV-030');

  mapOps(['add application'], 'AV-047');
  mapOps(['update application'], 'AV-048');
  mapOps(['delete application', 'remove service principal credentials'], 'AV-049');
  mapOps(['add owner to application', 'add owner to service principal'], 'AV-050');
  mapOps(['update service principal'], 'AV-051');
  mapOps(['add conditional access policy', 'update conditional access policy', 'delete conditional access policy'], 'AV-052');
  mapOps(['add named location', 'update named location', 'delete named location'], 'AV-053');
  mapOps(['update authorization policy'], 'AV-054');
  mapOps(['update cross-tenant access policy'], 'AV-055');
  mapOps(['update authentication strengths'], 'AV-056');
  mapOps(['add identity provider', 'set domain authentication', 'verify domain', 'set-msoldomainauthentication'], 'AV-057');
  mapOps(['add member to group', 'update dynamic group rule'], 'AV-058');
  mapOps(['invite external user', 'redeem external user invite'], 'AV-059');
  mapOps(['enable account', 'restore user'], 'AV-060');
  mapOps(['add device', 'update device'], 'AV-062');

  mapOps(['sharingpolicychanged', 'anonymouslinkupdated'], 'AV-067');
  mapOps(['sitecollectioncreated', 'sitecollectionadminadded'], 'AV-068');
  mapOps(['sharinginvitationcreated', 'sharinginvitationaccepted'], 'AV-069');
  mapOps(['anonymouslinkused'], 'AV-070');
  mapOps(['teamdeleted', 'channeldeleted'], 'AV-073');

  mapOps(['dlpruleundo'], 'AV-076');
  mapOps(['dlprulematch'], 'AV-077');
  mapOps(['sensitivitylabelremoved', 'labeldowngraded', 'filesensitivitylabelchanged'], 'AV-078');
  mapOps(['superuseraccess'], 'AV-079');
  mapOps(['new-compliancecase', 'set-compliancecase', 'new-compliancesearch', 'start-compliancesearch'], 'AV-083');
  mapOps(['remove-compliancesearch'], 'AV-084');

  mapOps(['createflow', 'editflow', 'createconnection'], 'AV-085');
  mapOps(['deleteflow'], 'AV-086');
  mapOps(['exportreport', 'downloadreport', 'exportdataset'], 'AV-087');
  mapOps(['publishtoweb', 'sharedashboard'], 'AV-088');
  mapOps(['copilotinteraction'], 'AV-090');

  function parseCsv(text) {
    const cleanText = String(text || '').replace(/^\uFEFF/, '');
    const rows = [];
    let row = [];
    let field = '';
    let inQuotes = false;

    for (let i = 0; i < cleanText.length; i++) {
      const ch = cleanText[i];
      if (inQuotes) {
        if (ch === '"') {
          if (cleanText[i + 1] === '"') {
            field += '"';
            i++;
          } else {
            inQuotes = false;
          }
        } else {
          field += ch;
        }
      } else if (ch === '"') {
        inQuotes = true;
      } else if (ch === ',') {
        row.push(field);
        field = '';
      } else if (ch === '\r' || ch === '\n') {
        if (ch === '\r' && cleanText[i + 1] === '\n') i++;
        row.push(field);
        if (row.length > 1 || row[0] !== '') rows.push(row);
        row = [];
        field = '';
      } else {
        field += ch;
      }
    }
    if (field.length > 0 || row.length > 0) {
      row.push(field);
      if (row.length > 1 || row[0] !== '') rows.push(row);
    }
    if (rows.length < 2) return [];

    const headers = rows[0].map((h, idx) => (h || ('Column' + idx)).trim());
    const out = [];
    for (let r = 1; r < rows.length; r++) {
      const vals = rows[r];
      if (!vals || vals.every((v) => !String(v).trim())) continue;
      const obj = {};
      for (let c = 0; c < headers.length; c++) {
        obj[headers[c]] = vals[c] !== undefined ? vals[c] : '';
      }
      out.push(obj);
    }
    return out;
  }

  function safeJsonParse(str) {
    if (typeof str !== 'string') return null;
    const trimmed = str.trim();
    if (!trimmed || (trimmed[0] !== '{' && trimmed[0] !== '[')) return null;
    try {
      return JSON.parse(trimmed);
    } catch (_) {
      return null;
    }
  }

  function flattenObject(obj, prefix, target) {
    const out = target || {};
    if (obj === null || obj === undefined) return out;
    if (typeof obj !== 'object') {
      if (prefix) out[prefix] = obj;
      return out;
    }
    if (Array.isArray(obj)) {
      if (obj.length === 0) {
        if (prefix) out[prefix] = '[]';
        return out;
      }
      const isKvList = obj.every((item) => item && typeof item === 'object' && 'Name' in item && 'Value' in item);
      if (isKvList) {
        const kvParts = [];
        for (let i = 0; i < obj.length; i++) {
          const k = String(obj[i].Name || '').trim();
          const v = obj[i].Value;
          if (k) {
            out[(prefix ? prefix + '.' : '') + k] = v;
            kvParts.push(k + '=' + v);
          }
        }
        if (prefix) out[prefix] = kvParts.join('; ');
        return out;
      }
      if (obj.every((v) => typeof v !== 'object' || v === null)) {
        out[prefix] = obj.join(', ');
        return out;
      }
      for (let i = 0; i < obj.length; i++) {
        flattenObject(obj[i], prefix + '[' + i + ']', out);
      }
      return out;
    }
    const keys = Object.keys(obj);
    for (let i = 0; i < keys.length; i++) {
      const k = keys[i];
      const nextKey = prefix ? prefix + '.' + k : k;
      const val = obj[k];
      if (val && typeof val === 'object') {
        flattenObject(val, nextKey, out);
      } else {
        out[nextKey] = val;
      }
    }
    return out;
  }

  function cleanIp(raw) {
    if (!raw) return '';
    const s = String(raw).trim();
    const bracketV6 = s.match(/^\[([0-9a-fA-F:]+)\](?::\d+)?$/);
    if (bracketV6) return bracketV6[1];
    const v4Port = s.match(/^(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?$/);
    if (v4Port) return v4Port[1];
    return s;
  }

  function pickFirst(flat, candidates) {
    for (let i = 0; i < candidates.length; i++) {
      const val = flat[candidates[i]];
      if (val !== undefined && val !== null && String(val).trim() !== '') {
        return String(val).trim();
      }
    }
    return '';
  }

  function normalizeRecord(rawRecord, index) {
    const base = Object.assign({}, rawRecord);
    let parsedAuditData = null;

    if (typeof base.AuditData === 'string') {
      parsedAuditData = safeJsonParse(base.AuditData);
    } else if (base.AuditData && typeof base.AuditData === 'object') {
      parsedAuditData = base.AuditData;
    }

    const flat = {};
    const topKeys = Object.keys(base);
    for (let i = 0; i < topKeys.length; i++) {
      const k = topKeys[i];
      if (k === 'AuditData' && parsedAuditData) continue;
      const v = base[k];
      if (v && typeof v === 'object') {
        flattenObject(v, k, flat);
      } else {
        flat[k] = v;
      }
    }

    if (parsedAuditData) {
      flattenObject(parsedAuditData, 'AuditData', flat);
    }

    const hasXdrEmail = Boolean(flat.NetworkMessageId || flat.DeliveryAction || flat.SenderFromAddress || flat.EmailDirection || flat.UrlChain);
    const hasXdrClick = Boolean(flat.Url && (flat.ActionType === 'ClickAllowed' || flat.ActionType === 'ClickBlocked' || flat.IsClickedThrough !== undefined));
    const hasXdrAttach = Boolean(flat.FileName && flat.SHA256 && flat.NetworkMessageId !== undefined);
    const hasXdrCloud = Boolean(flat.ActionType && (flat.AccountObjectId || flat.AccountDisplayName || flat.RawEventData));
    const hasXdrIdentity = Boolean(flat.ActionType && (flat.LogonType || flat.FailureReason || flat.TargetAccount || flat.DestinationDeviceName));
    const isDefenderXdr = hasXdrEmail || hasXdrClick || hasXdrAttach || hasXdrCloud || hasXdrIdentity;

    const isGraphActivity = Boolean(flat.requestUri || flat.RequestUri || flat.responseStatusCode !== undefined || flat.ResponseStatusCode !== undefined);
    const isIntuneAudit = Boolean(flat.componentName || (flat.activityType && !flat.activityDisplayName) || /DeviceManagementScript|DeviceHealthScript|DeviceCompliancePolicy|BitLocker|ManagedDevice/i.test(String(flat.OperationName || flat.activityType || flat.displayName || '')));

    const isEntraSignIn = Boolean(flat.userPrincipalName || flat.ipAddress || flat.conditionalAccessStatus || flat['status.errorCode'] !== undefined || flat.ResultType !== undefined);
    const isEntraAudit = Boolean(flat.activityDisplayName || flat['initiatedBy.user.userPrincipalName'] || flat['initiatedBy.app.displayName']);

    let sourceType = 'Purview UAL';
    if (!parsedAuditData && !flat.Operation) {
      if (isDefenderXdr) sourceType = 'Defender XDR';
      else if (isGraphActivity || isIntuneAudit) sourceType = 'Graph / Intune';
      else if (isEntraSignIn && !flat.activityDisplayName) sourceType = 'Entra Sign-In';
      else if (isEntraAudit) sourceType = 'Entra Audit';
    }

    const timestamp = pickFirst(flat, [
      'AuditData.CreationTime',
      'CreationTime',
      'CreationDate',
      'createdDateTime',
      'activityDateTime',
      'Timestamp',
      'TimeGenerated',
      'activityDateTimeUtc'
    ]);

    const actor = pickFirst(flat, [
      'AuditData.UserId',
      'UserId',
      'UserIds',
      'userPrincipalName',
      'UserPrincipalName',
      'initiatedBy.user.userPrincipalName',
      'initiatedBy.app.displayName',
      'actor.userPrincipalName',
      'AccountUpn',
      'AccountDisplayName',
      'RecipientEmailAddress',
      'SenderFromAddress',
      'InitiatingUser',
      'AuditData.Actor[0].ID',
      'AuditData.MailboxOwnerUPN',
      'appId',
      'AppId'
    ]) || 'Unknown';

    const operation = pickFirst(flat, [
      'AuditData.Operation',
      'Operation',
      'Operations',
      'activityDisplayName',
      'OperationName',
      'ActionType',
      'activityType',
      'requestMethod',
      'RequestMethod',
      'appDisplayName'
    ]) || (sourceType === 'Entra Sign-In' ? 'UserSignIn' : (sourceType === 'Defender XDR' ? 'XdrEvent' : 'UnknownOperation'));

    const rawIp = pickFirst(flat, [
      'AuditData.ClientIP',
      'AuditData.ClientIPAddress',
      'AuditData.ActorIpAddress',
      'ClientIP',
      'IPAddress',
      'ipAddress',
      'IpAddress',
      'clientIpAddress',
      'SenderIPv4',
      'initiatedBy.user.ipAddress',
      'actor.ipAddress'
    ]);
    const clientIp = cleanIp(rawIp);

    const userAgent = pickFirst(flat, [
      'AuditData.ExtendedProperties.UserAgent',
      'AuditData.UserAgent',
      'AuditData.ClientInfoString',
      'userAgent',
      'UserAgent',
      'AuditData.DeviceProperties.BrowserType'
    ]);

    const clientApp = pickFirst(flat, [
      'clientAppUsed',
      'ClientAppUsed',
      'AuditData.ClientAppId',
      'AuditData.AppAccessContext.ClientAppId',
      'appDisplayName',
      'AppId',
      'appId',
      'AuditData.ApplicationDisplayName',
      'Application'
    ]);

    const workloadRaw = pickFirst(flat, [
      'AuditData.Workload',
      'Workload',
      'category',
      'componentName',
      'resourceDisplayName',
      'Application'
    ]);
    const recTypeNum = Number(pickFirst(flat, ['AuditData.RecordType', 'RecordType']));
    const workload = workloadRaw || RECORD_TYPES[recTypeNum] || sourceType;

    const country = pickFirst(flat, [
      'location.countryOrRegion',
      'LocationDetails.countryOrRegion',
      'AuditData.Location.CountryOrRegion',
      'AuditData.ClientRegion',
      'CountryCode'
    ]);
    const city = pickFirst(flat, [
      'location.city',
      'LocationDetails.city',
      'AuditData.Location.City'
    ]);

    const errCodeRaw = flat['status.errorCode'] !== undefined ? flat['status.errorCode'] : flat.ResultType;
    const errCode = errCodeRaw !== undefined && errCodeRaw !== '' && !Number.isNaN(Number(errCodeRaw)) ? Number(errCodeRaw) : null;
    const resultStatus = pickFirst(flat, [
      'AuditData.ResultStatus',
      'ResultStatus',
      'result',
      'activityResult',
      'DeliveryAction',
      'ActionResult',
      'conditionalAccessStatus',
      'ConditionalAccessStatus',
      'responseStatusCode',
      'ResponseStatusCode'
    ]) || (errCode !== null ? (errCode === 0 ? 'Success' : ('Error ' + errCode + (ENTRA_ERROR_CODES[errCode] ? ' (' + ENTRA_ERROR_CODES[errCode] + ')' : ''))) : 'Logged');

    const target = pickFirst(flat, [
      'requestUri',
      'RequestUri',
      'Url',
      'FileName',
      'Subject',
      'AuditData.ObjectId',
      'AuditData.SourceFileName',
      'AuditData.DestinationFileName',
      'AuditData.Parameters.Name',
      'AuditData.Parameters.MoveToFolder',
      'AuditData.Parameters.ForwardTo',
      'AuditData.Parameters.ForwardingSmtpAddress',
      'AuditData.Target[0].ID',
      'targetResources[0].displayName',
      'targetResources[0].userPrincipalName',
      'resources[0].displayName',
      'TargetAccount',
      'resourceDisplayName',
      'AuditData.MailboxOwnerUPN'
    ]);

    const sessionId = pickFirst(flat, [
      'sessionId',
      'SessionId',
      'correlationId',
      'CorrelationId',
      'AuditData.SessionId',
      'AuditData.CorrelationId'
    ]);

    const searchBlob = Object.keys(flat)
      .map((k) => k + ':' + flat[k])
      .join(' ')
      .toLowerCase();

    return {
      index: index,
      sourceType: sourceType,
      timestamp: timestamp,
      epochMs: timestamp ? (Date.parse(timestamp) || 0) : 0,
      actor: actor,
      operation: operation,
      workload: workload,
      clientIp: clientIp,
      location: [city, country].filter(Boolean).join(', '),
      country: country,
      userAgent: userAgent,
      clientApp: clientApp,
      status: resultStatus,
      errorCode: errCode,
      target: target,
      sessionId: sessionId,
      flat: flat,
      raw: rawRecord,
      parsedAuditData: parsedAuditData,
      searchBlob: searchBlob,
      detections: [],
      maxSeverity: 'clean'
    };
  }

  function evaluateRules(records, options) {
    const opts = options || {};
    const disabledPacks = new Set(opts.disabledPacks || []);
    const disabledRules = new Set(opts.disabledRules || []);

    // Pre-pass: cross-event correlation counters
    const actorCountries = new Map();
    const actorIps = new Map();
    const actorDownloads = new Map();
    const actorDeletes = new Map();
    const actorStages = new Map();
    const actorReconViews = new Map();
    const actorSyncUploads = new Map();
    const ip50034Users = new Map();
    const ip50126Users = new Map();
    const actor500121Count = new Map();
    const sessionIps = new Map();
    const sessionOses = new Map();
    const graphMsgActorCalls = new Map();

    for (let i = 0; i < records.length; i++) {
      const rec = records[i];
      const actorKey = rec.actor.toLowerCase();
      const opLow = rec.operation.toLowerCase();
      const ip = rec.clientIp;
      const isPubIp = ip && !PRIVATE_IP_RE.test(ip);

      if (actorKey && actorKey !== 'unknown') {
        if (rec.country) {
          if (!actorCountries.has(actorKey)) actorCountries.set(actorKey, new Set());
          actorCountries.get(actorKey).add(rec.country.toUpperCase());
        }
        if (isPubIp) {
          if (!actorIps.has(actorKey)) actorIps.set(actorKey, new Set());
          actorIps.get(actorKey).add(ip);
        }
        if (opLow === 'filedownloaded' || opLow === 'filesyncdownloadedfull') {
          actorDownloads.set(actorKey, (actorDownloads.get(actorKey) || 0) + 1);
        } else if (opLow === 'filedeleted' || opLow === 'filedeletedfirststagerecyclebin' || opLow === 'filedeletedsecondstagerecyclebin') {
          actorDeletes.set(actorKey, (actorDeletes.get(actorKey) || 0) + 1);
        } else if (opLow === 'filemoved' || opLow === 'filecopied') {
          actorStages.set(actorKey, (actorStages.get(actorKey) || 0) + 1);
        } else if (opLow === 'fileaccessedextended' || opLow === 'filepreviewed') {
          actorReconViews.set(actorKey, (actorReconViews.get(actorKey) || 0) + 1);
        } else if (opLow === 'filesyncuploadedfull') {
          actorSyncUploads.set(actorKey, (actorSyncUploads.get(actorKey) || 0) + 1);
        }
        if (rec.errorCode === 500121) {
          actor500121Count.set(actorKey, (actor500121Count.get(actorKey) || 0) + 1);
        }
      }

      if (isPubIp && actorKey && actorKey !== 'unknown') {
        if (rec.errorCode === 50034) {
          if (!ip50034Users.has(ip)) ip50034Users.set(ip, new Set());
          ip50034Users.get(ip).add(actorKey);
        } else if (rec.errorCode === 50126) {
          if (!ip50126Users.has(ip)) ip50126Users.set(ip, new Set());
          ip50126Users.get(ip).add(actorKey);
        }
      }

      if (rec.sessionId) {
        if (isPubIp) {
          if (!sessionIps.has(rec.sessionId)) sessionIps.set(rec.sessionId, new Set());
          sessionIps.get(rec.sessionId).add(ip);
        }
        const osFam = detectOsFamily(rec.userAgent);
        if (osFam) {
          if (!sessionOses.has(rec.sessionId)) sessionOses.set(rec.sessionId, new Set());
          sessionOses.get(rec.sessionId).add(osFam);
        }
      }

      const uri = String(rec.flat.requestUri || rec.flat.RequestUri || '');
      const meth = String(rec.flat.requestMethod || rec.flat.RequestMethod || '').toUpperCase();
      if (uri && meth === 'GET' && GRAPH_MSG_SCRAPE_RE.test(uri)) {
        const gk = (actorKey || ip || 'graph') + '|' + (ip || '');
        graphMsgActorCalls.set(gk, (graphMsgActorCalls.get(gk) || 0) + 1);
      }
    }

    const ruleHits = {};
    for (let i = 0; i < DETECTION_RULES.length; i++) {
      ruleHits[DETECTION_RULES[i].id] = { rule: DETECTION_RULES[i], matchedIndexes: [] };
    }

    function allowRule(id) {
      if (disabledRules.has(id)) return false;
      const r = RULE_BY_ID[id];
      return Boolean(r && !disabledPacks.has(r.pack));
    }

    for (let i = 0; i < records.length; i++) {
      const rec = records[i];
      const op = rec.operation.toLowerCase();
      const ua = rec.userAgent.toLowerCase();
      const app = rec.clientApp.toLowerCase();
      const wl = rec.workload.toLowerCase();
      const blob = rec.searchBlob;
      const actorKey = rec.actor.toLowerCase();
      const f = rec.flat;
      const hitSet = new Set();

      // Exact operation map (fast O(1) lookup)
      const mapped = EXACT_OP_RULES.get(op);
      if (mapped) {
        for (let m = 0; m < mapped.length; m++) hitSet.add(mapped[m]);
      }

      // === CORE RULES (AV-001..AV-012) — tightened precision ===
      if (op === 'new-inboxrule' || op === 'set-inboxrule' || op === 'updateinboxrules') {
        const paramsStr = String(
          f['AuditData.Parameters'] || f.Parameters ||
          f['AuditData.Parameters.MoveToFolder'] || f['AuditData.Parameters.ForwardTo'] ||
          f['AuditData.Parameters.RedirectTo'] || f['AuditData.Parameters.DeleteMessage'] ||
          f['AuditData.Parameters.MarkAsRead'] || (op === 'updateinboxrules' ? blob : '')
        );
        if (INBOX_STEALTH_RE.test(paramsStr) || INBOX_STEALTH_RE.test(rec.target)) {
          hitSet.add('AV-001');
        }
      }

      if (LEGACY_APP_RE.test(app) || LEGACY_UA_RE.test(ua)) hitSet.add('AV-002');
      if (SCRIPT_UA_RE.test(ua)) hitSet.add('AV-003');

      if (
        op.indexOf('security info') !== -1 ||
        op.indexOf('strongauthentication') !== -1 ||
        op.indexOf('authentication method') !== -1
      ) {
        hitSet.add('AV-004');
      }

      if (
        op === 'consent to application' ||
        op === 'add oauth2permissiongrant' ||
        op === 'add delegated permission grant' ||
        op === 'add app role assignment to service principal' ||
        op === 'add app role assignment grant to user' ||
        op === 'add service principal credentials' ||
        op === 'add application'
      ) {
        hitSet.add('AV-005');
      }

      const riskLevel = String(f.riskLevelDuringSignIn || f.riskLevelAggregated || f.RiskLevelDuringSignIn || '').toLowerCase();
      const caStatus = String(f.conditionalAccessStatus || f.ConditionalAccessStatus || '').toLowerCase();
      if (
        riskLevel === 'high' || riskLevel === 'medium' ||
        caStatus === 'failure' ||
        rec.errorCode === 53003 || rec.errorCode === 50074 || rec.errorCode === 50076 || rec.errorCode === 50126
      ) {
        hitSet.add('AV-006');
      }

      if (op === 'mailitemsaccessed' || (op.indexOf('searchqueryinitiated') !== -1 && RECON_KW_RE.test(blob))) {
        hitSet.add('AV-007');
      }

      if (
        op === 'new-transportrule' || op === 'set-transportrule' || op === 'set-hostedoutboundspamfilterpolicy' ||
        (op === 'set-mailbox' && /(forwardingsmtpaddress|forwardingaddress|delivertomailboxandforward)/i.test(String(f['AuditData.Parameters'] || f.Parameters || blob)))
      ) {
        hitSet.add('AV-008');
      }

      const cSet = actorCountries.get(actorKey);
      const iSet = actorIps.get(actorKey);
      if ((cSet && cSet.size >= 2) || (iSet && iSet.size >= 3)) hitSet.add('AV-009');

      if (
        op === 'anonymouslinkcreated' || op === 'companylinkcreated' || op === 'addedtosecurelink' || op === 'sharingset' ||
        ((op === 'filedownloaded' || op === 'filesyncdownloadedfull') && (actorDownloads.get(actorKey) || 0) >= 3)
      ) {
        hitSet.add('AV-010');
      }

      if (
        op === 'add member to role' || op === 'add eligible member to role' || op === 'update role setting' ||
        op === 'reset user password' || op === 'reset password (by admin)' || op.indexOf('disable strongauth') !== -1
      ) {
        hitSet.add('AV-011');
      }

      if (op === 'set-adminauditlogconfig' || op === 'remove-mailboxsearch' || op === 'new-compliancesearchaction' || op === 'harddelete') {
        hitSet.add('AV-012');
      }

      // === ENTRA SIGN-IN, AADSTS & AiTM (AV-031..AV-046) ===
      const xfer = String(f.originalTransferMethod || f.OriginalTransferMethod || '').toLowerCase();
      if (xfer === 'devicecodeflow' || rec.errorCode === 70016) hitSet.add('AV-031');
      if (rec.errorCode === 50053) hitSet.add('AV-032');
      if (rec.errorCode === 50055 || rec.errorCode === 50056) hitSet.add('AV-033');
      if (rec.errorCode === 50057) hitSet.add('AV-034');
      if (rec.errorCode === 50034 && rec.clientIp && ip50034Users.has(rec.clientIp) && ip50034Users.get(rec.clientIp).size >= 5) hitSet.add('AV-035');
      if (rec.errorCode === 50126 && rec.clientIp && ip50126Users.has(rec.clientIp) && ip50126Users.get(rec.clientIp).size >= 5) hitSet.add('AV-036');
      if (rec.errorCode === 500121 && (actor500121Count.get(actorKey) || 0) >= 3) hitSet.add('AV-037');
      if (rec.errorCode === 50140 || rec.errorCode === 50199) hitSet.add('AV-038');
      if (rec.errorCode === 53000 || rec.errorCode === 53001 || rec.errorCode === 53002) hitSet.add('AV-039');
      if (rec.errorCode === 530034) hitSet.add('AV-040');
      if (rec.errorCode === 530032 || rec.errorCode === 530035) hitSet.add('AV-041');
      if (rec.errorCode === 7000215 || rec.errorCode === 7000222) hitSet.add('AV-042');
      if (rec.errorCode === 70043 || rec.errorCode === 70044 || rec.errorCode === 700082 || rec.errorCode === 50173 || rec.errorCode === 50133) hitSet.add('AV-043');
      if (rec.sessionId) {
        const sIps = sessionIps.get(rec.sessionId);
        const sOses = sessionOses.get(rec.sessionId);
        if ((sIps && sIps.size >= 2) || (sOses && sOses.size >= 2)) hitSet.add('AV-044');
      }
      const xTenant = String(f.crossTenantAccessType || f.CrossTenantAccessType || '');
      if (xTenant && xTenant.toLowerCase() !== 'none' && (riskLevel === 'high' || riskLevel === 'medium' || caStatus === 'failure' || rec.errorCode === 50020)) {
        hitSet.add('AV-045');
      }
      if (caStatus === 'notapplied' && rec.sourceType === 'Entra Sign-In' && (rec.errorCode === 0 || rec.errorCode === null)) {
        hitSet.add('AV-046');
      }

      // === OAUTH HIGH-RISK SCOPES (AV-061) ===
      if (
        (op === 'consent to application' || op === 'add oauth2permissiongrant' || op === 'add delegated permission grant' || op === 'add app role assignment to service principal') &&
        HIGH_RISK_SCOPES_RE.test(blob)
      ) {
        hitSet.add('AV-061');
      }

      // === SHAREPOINT, ONEDRIVE & TEAMS (AV-063..AV-075) ===
      if ((op === 'filedeleted' || op === 'filedeletedfirststagerecyclebin' || op === 'filedeletedsecondstagerecyclebin') && (actorDeletes.get(actorKey) || 0) >= 5) hitSet.add('AV-063');
      if (op === 'filerenamed' && RANSOM_EXT_RE.test(String(f['AuditData.DestinationFileName'] || f.DestinationFileName || rec.target || ''))) hitSet.add('AV-064');
      if ((op === 'filemoved' || op === 'filecopied') && (actorStages.get(actorKey) || 0) >= 5) hitSet.add('AV-065');
      if ((op === 'fileaccessedextended' || op === 'filepreviewed') && (actorReconViews.get(actorKey) || 0) >= 5) hitSet.add('AV-066');
      if (wl === 'microsoftteams' || op.indexOf('teams') !== -1) {
        if (op === 'memberrolechanged' || (op === 'memberadded' && EXTERNAL_GUEST_RE.test(blob))) hitSet.add('AV-071');
        if (op === 'appinstalled' || op === 'botaddedtoteam' || op === 'tabadded') hitSet.add('AV-072');
        if (op.indexOf('federation') !== -1 || op.indexOf('externalaccess') !== -1) hitSet.add('AV-074');
      }
      if (op === 'filesyncuploadedfull' && (actorSyncUploads.get(actorKey) || 0) >= 5) hitSet.add('AV-075');

      // === PURVIEW HOLDS & RETENTION (AV-080..AV-082) ===
      if (op === 'set-mailbox' && /litigationholdenabled/i.test(blob) && /false/i.test(String(f['AuditData.Parameters.LitigationHoldEnabled'] || f['AuditData.Parameters'] || f.Parameters || blob))) {
        hitSet.add('AV-080');
      }
      if (op.indexOf('retentioncompliancepolicy') !== -1 || op === 'remove-retentionlabel' || op === 'retentionlabelremoved') hitSet.add('AV-081');
      if (op.indexOf('unifiedauditlogretentionpolicy') !== -1) hitSet.add('AV-082');

      // === FORMS (AV-089) ===
      if ((op === 'createform' || op === 'updateform') && FORM_PHISH_KW_RE.test(blob)) hitSet.add('AV-089');

      // === DEFENDER XDR (AV-091..AV-100) ===
      if (rec.sourceType === 'Defender XDR' || f.NetworkMessageId !== undefined || f.ActionType !== undefined) {
        const delivery = String(f.DeliveryAction || '').toLowerCase();
        const threats = String(f.ThreatTypes || '');
        if (delivery === 'delivered' && /(phish|malware|highconfphish|spam)/i.test(threats)) hitSet.add('AV-091');
        if (String(f.EmailDirection || '').toLowerCase() === 'inbound' && /(fail|softfail)/i.test(String(f.AuthenticationDetails || ''))) hitSet.add('AV-092');
        if (op === 'clickallowed' && (/(phish|malware)/i.test(threats) || String(f.IsClickedThrough).toLowerCase() === 'true')) hitSet.add('AV-093');
        if (f.FileName && SUSPICIOUS_ATTACH_EXT_RE.test(String(f.FileName))) hitSet.add('AV-094');
        if (f.ActionResult !== undefined && (String(f.ActionResult).toLowerCase() !== 'success' || op.indexOf('zap') !== -1)) hitSet.add('AV-095');
        if (f.Url && /^https?:\/\/\d{1,3}(?:\.\d{1,3}){3}/i.test(String(f.Url))) hitSet.add('AV-096');
        if ((f.AccountObjectId !== undefined || f.RawEventData !== undefined) && /(inboxrule|anonymous|oauth|role|download|forward)/i.test(op)) hitSet.add('AV-097');
        if (op === 'logonfailed') hitSet.add('AV-098');
        if (f.TargetAccount !== undefined && /(password|group|account|spn|replication)/i.test(op)) hitSet.add('AV-099');
        if (op === 'quarantine release' || op.indexOf('tabl') !== -1 || op.indexOf('tenant allow') !== -1) hitSet.add('AV-100');
      }

      // === GRAPH ACTIVITY & INTUNE (AV-101..AV-108) ===
      const reqUri = String(f.requestUri || f.RequestUri || '');
      const reqMethod = String(f.requestMethod || f.RequestMethod || '').toUpperCase();
      const respCode = Number(f.responseStatusCode !== undefined ? f.responseStatusCode : (f.ResponseStatusCode !== undefined ? f.ResponseStatusCode : NaN));
      if (reqUri) {
        if (reqMethod === 'GET' && GRAPH_MSG_SCRAPE_RE.test(reqUri)) {
          const gk = (actorKey || rec.clientIp || 'graph') + '|' + (rec.clientIp || '');
          if ((graphMsgActorCalls.get(gk) || 0) >= 3) hitSet.add('AV-101');
        }
        if (GRAPH_DRIVE_SCRAPE_RE.test(reqUri)) hitSet.add('AV-102');
        if ((reqMethod === 'POST' || reqMethod === 'PATCH' || reqMethod === 'PUT' || reqMethod === 'DELETE') && GRAPH_ROLE_PATH_RE.test(reqUri)) hitSet.add('AV-103');
        if ((respCode === 401 || respCode === 403) && HIGH_VALUE_GRAPH_RE.test(reqUri)) hitSet.add('AV-104');
      }
      if (/devicemanagementscript|devicehealthscript|remediation/i.test(op + ' ' + String(f.componentName || ''))) hitSet.add('AV-105');
      if (/bitlocker|laps|devicelocalcredentials/i.test(op + ' ' + String(f.displayName || ''))) hitSet.add('AV-106');
      if (/\b(wipe|retire|delete manageddevice|remotelock|resetpasscode)\b/i.test(op)) hitSet.add('AV-107');
      if (/devicecompliancepolicy|deviceconfiguration|roledefinition/i.test(op + ' ' + String(f.componentName || ''))) hitSet.add('AV-108');

      // Apply pack/rule toggles & sort by severity rank
      const hits = [];
      hitSet.forEach(function (ruleId) {
        if (allowRule(ruleId)) hits.push(ruleId);
      });
      hits.sort(function (a, b) {
        return SEVERITY_RANK[RULE_BY_ID[b].severity] - SEVERITY_RANK[RULE_BY_ID[a].severity] || (a < b ? -1 : 1);
      });

      rec.detections = hits;
      let maxRank = 0;
      let maxSev = 'clean';
      for (let h = 0; h < hits.length; h++) {
        const ruleId = hits[h];
        ruleHits[ruleId].matchedIndexes.push(i);
        const sev = ruleHits[ruleId].rule.severity;
        if (SEVERITY_RANK[sev] > maxRank) {
          maxRank = SEVERITY_RANK[sev];
          maxSev = sev;
        }
      }
      rec.maxSeverity = maxSev;
    }

    const activeFindings = Object.keys(ruleHits)
      .map((id) => ({
        rule: ruleHits[id].rule,
        count: ruleHits[id].matchedIndexes.length,
        matchedIndexes: ruleHits[id].matchedIndexes
      }))
      .filter((entry) => entry.count > 0)
      .sort((a, b) => SEVERITY_RANK[b.rule.severity] - SEVERITY_RANK[a.rule.severity] || b.count - a.count || (a.rule.id < b.rule.id ? -1 : 1));

    return activeFindings;
  }

  function extractRawRecords(inputText) {
    const trimmed = String(inputText || '').trim();
    if (!trimmed) return [];

    if (trimmed[0] === '{' || trimmed[0] === '[') {
      try {
        const parsed = JSON.parse(trimmed);
        if (Array.isArray(parsed)) return parsed;
        if (parsed && Array.isArray(parsed.value)) return parsed.value;
        if (parsed && Array.isArray(parsed.Records)) return parsed.Records;
        if (parsed && Array.isArray(parsed.events)) return parsed.events;
        if (parsed && typeof parsed === 'object') return [parsed];
      } catch (_) {
        const lines = trimmed.split(/\r?\n/);
        const jsonlRecords = [];
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i].trim();
          if (!line) continue;
          const obj = safeJsonParse(line);
          if (obj && typeof obj === 'object') jsonlRecords.push(obj);
        }
        if (jsonlRecords.length > 0) return jsonlRecords;
      }
    }

    return parseCsv(trimmed);
  }

  function extractIocs(records) {
    const ips = new Map();
    const actors = new Map();
    const userAgents = new Map();
    const apps = new Map();
    const suspiciousTargets = new Set();
    const urls = new Set();
    const flatKeys = new Set();
    const schemaCounts = new Map();

    for (let i = 0; i < records.length; i++) {
      const rec = records[i];
      Object.keys(rec.flat).forEach((k) => flatKeys.add(k));
      schemaCounts.set(rec.sourceType, (schemaCounts.get(rec.sourceType) || 0) + 1);
      if (rec.clientIp) ips.set(rec.clientIp, (ips.get(rec.clientIp) || 0) + 1);
      if (rec.actor && rec.actor !== 'Unknown') actors.set(rec.actor, (actors.get(rec.actor) || 0) + 1);
      if (rec.userAgent) userAgents.set(rec.userAgent, (userAgents.get(rec.userAgent) || 0) + 1);
      if (rec.clientApp) apps.set(rec.clientApp, (apps.get(rec.clientApp) || 0) + 1);
      if (rec.detections.length > 0 && rec.target) suspiciousTargets.add(rec.target);
      const u = rec.flat.Url || rec.flat.requestUri || rec.flat.RequestUri;
      if (u && /^https?:\/\//i.test(String(u))) urls.add(String(u));
    }

    function topEntries(map) {
      return Array.from(map.entries())
        .sort((a, b) => b[1] - a[1])
        .map(([value, count]) => ({ value: value, count: count }));
    }

    return {
      uniqueFlatKeyCount: flatKeys.size,
      ips: topEntries(ips),
      actors: topEntries(actors),
      userAgents: topEntries(userAgents),
      apps: topEntries(apps),
      suspiciousTargets: Array.from(suspiciousTargets),
      urls: Array.from(urls),
      schemas: topEntries(schemaCounts)
    };
  }

  function defang(val) {
    return String(val === null || val === undefined ? '' : val)
      .replace(/\bhttps:\/\//gi, 'hxxps://')
      .replace(/\bhttp:\/\//gi, 'hxxp://')
      .replace(/(\d{1,3}\.\d{1,3}\.\d{1,3})\.(\d{1,3})/g, '$1[.]$2')
      .replace(/([a-z0-9-]+)\.([a-z]{2,})(?=[\/:?#\s]|$)/gi, '$1[.]$2');
  }

  function analyzeLogs(input, options) {
    const chunks = Array.isArray(input) ? input : [input];
    let rawRecords = [];
    for (let i = 0; i < chunks.length; i++) {
      const part = String(chunks[i] || '').trim();
      if (!part) continue;
      rawRecords = rawRecords.concat(extractRawRecords(part));
    }
    const records = rawRecords.map((raw, idx) => normalizeRecord(raw, idx));
    records.sort((a, b) => a.epochMs - b.epochMs);
    for (let i = 0; i < records.length; i++) records[i].index = i;

    const findings = evaluateRules(records, options);
    const iocs = extractIocs(records);

    const tacticCounts = new Map();
    const packCounts = new Map();
    findings.forEach((entry) => {
      tacticCounts.set(entry.rule.tactic, (tacticCounts.get(entry.rule.tactic) || 0) + entry.count);
      packCounts.set(entry.rule.pack, (packCounts.get(entry.rule.pack) || 0) + 1);
    });

    const critCount = records.filter((r) => r.maxSeverity === 'critical').length;
    const highCount = records.filter((r) => r.maxSeverity === 'high').length;
    const medCount = records.filter((r) => r.maxSeverity === 'medium').length;
    const huntCount = records.filter((r) => r.maxSeverity === 'hunting').length;
    const validEpochs = records.filter((r) => r.epochMs > 0).map((r) => r.epochMs);
    const minTs = validEpochs.length ? new Date(Math.min.apply(null, validEpochs)).toISOString() : '';
    const maxTs = validEpochs.length ? new Date(Math.max.apply(null, validEpochs)).toISOString() : '';

    return {
      records: records,
      findings: findings,
      iocs: iocs,
      tactics: Array.from(tacticCounts.entries()).sort((a, b) => b[1] - a[1]).map(([name, count]) => ({ name, count })),
      packs: Array.from(packCounts.entries()).sort((a, b) => b[1] - a[1]).map(([id, rulesFired]) => ({ id, rulesFired })),
      summary: {
        totalEvents: records.length,
        flattenedKeys: iocs.uniqueFlatKeyCount,
        uniqueActors: iocs.actors.length,
        uniqueIps: iocs.ips.length,
        criticalEvents: critCount,
        highEvents: highCount,
        mediumEvents: medCount,
        huntingEvents: huntCount,
        rulesTriggered: findings.length,
        totalRuleCatalog: DETECTION_RULES.length,
        timeStart: minTs,
        timeEnd: maxTs
      }
    };
  }

  function sanitizeCsvCell(val) {
    let s = val === null || val === undefined ? '' : String(val);
    if (/^[=+\-@\t\r]/.test(s)) {
      s = "'" + s;
    }
    return '"' + s.replace(/"/g, '""') + '"';
  }

  function toFlattenedCsv(records, options) {
    if (!records || records.length === 0) return '';
    const shouldDefang = Boolean(options && options.defang);
    const fixedCols = ['Timestamp', 'SourceType', 'MaxSeverity', 'Detections', 'Actor', 'Operation', 'Workload', 'ClientIP', 'Location', 'Status', 'UserAgent', 'ClientApp', 'Target'];
    const dynamicKeys = new Set();
    for (let i = 0; i < records.length; i++) {
      const keys = Object.keys(records[i].flat);
      for (let j = 0; j < keys.length; j++) dynamicKeys.add(keys[j]);
    }
    const sortedDyn = Array.from(dynamicKeys).sort();
    const headers = fixedCols.concat(sortedDyn);
    const lines = [headers.map(sanitizeCsvCell).join(',')];

    for (let i = 0; i < records.length; i++) {
      const r = records[i];
      const baseVals = [
        r.timestamp,
        r.sourceType,
        r.maxSeverity,
        r.detections.join('|'),
        r.actor,
        r.operation,
        r.workload,
        shouldDefang ? defang(r.clientIp) : r.clientIp,
        r.location,
        r.status,
        r.userAgent,
        r.clientApp,
        shouldDefang ? defang(r.target) : r.target
      ];
      const dynVals = sortedDyn.map((k) => r.flat[k]);
      lines.push(baseVals.concat(dynVals).map(sanitizeCsvCell).join(','));
    }
    return lines.join('\r\n');
  }

  function toKqlPack(analysis) {
    const lines = [
      '// AuditVane Generated Sentinel & Defender XDR Hunting Pack',
      '// Generated: ' + new Date().toISOString() + ' (100% Client-Side)',
      '// Triggered Rules: ' + (analysis.findings ? analysis.findings.length : 0) + ' of ' + DETECTION_RULES.length,
      ''
    ];
    (analysis.findings || []).forEach((f) => {
      lines.push('// [' + f.rule.severity.toUpperCase() + '] ' + f.rule.id + ': ' + f.rule.title + ' (' + f.rule.mitre + ') — ' + f.count + ' hit(s)');
      lines.push(f.rule.kql);
      lines.push('');
    });
    return lines.join('\n');
  }

  function toMarkdownReport(analysis, options) {
    const s = analysis.summary;
    const shouldDefang = Boolean(options && options.defang);
    const sha256 = (options && options.sha256) || '';
    const fmt = (v) => (shouldDefang ? defang(v) : v);

    const lines = [
      '# AuditVane M365, Entra ID, Defender XDR & Graph Incident Report',
      '',
      '- **Generated:** ' + new Date().toISOString() + ' (100% Client-Side · 0 Bytes Uploaded)',
      ...(sha256 ? ['- **Evidence SHA-256:** `' + sha256 + '`'] : []),
      '- **Events Parsed:** ' + s.totalEvents + ' (' + s.flattenedKeys + ' flattened fields)',
      '- **Schemas:** ' + analysis.iocs.schemas.map((x) => x.value + ' (' + x.count + ')').join(', '),
      '- **Time Range (UTC):** ' + (s.timeStart || 'N/A') + ' -> ' + (s.timeEnd || 'N/A'),
      '- **Actors / UPNs:** ' + s.uniqueActors + ' | **Unique IPs:** ' + s.uniqueIps,
      '- **Triggered Rules:** ' + s.rulesTriggered + ' / ' + DETECTION_RULES.length + ' (' + s.criticalEvents + ' critical, ' + s.highEvents + ' high, ' + s.mediumEvents + ' medium, ' + s.huntingEvents + ' hunting)',
      '',
      '## Detection Findings'
    ];

    if (analysis.findings.length === 0) {
      lines.push('No detection rules triggered on the loaded dataset with the active rule packs.');
    } else {
      analysis.findings.forEach((f) => {
        lines.push('### [' + f.rule.severity.toUpperCase() + '] ' + f.rule.id + ': ' + f.rule.title + ' (' + f.count + ' events)');
        lines.push('- **MITRE ATT&CK:** ' + f.rule.mitre + ' (' + f.rule.tactic + ')');
        lines.push('- **Why it fired:** ' + f.rule.description);
        lines.push('- **Common false positives:** ' + f.rule.fpNote);
        lines.push('- **Remediation:** ' + f.rule.remediation);
        lines.push('- **KQL:** `' + f.rule.kql + '`');
        lines.push('');
      });
    }

    lines.push('## Extracted Indicators of Compromise (IOCs)');
    lines.push('### Source IP Addresses');
    analysis.iocs.ips.slice(0, 30).forEach((ip) => lines.push('- `' + fmt(ip.value) + '` (' + ip.count + ' events)'));
    lines.push('');
    lines.push('### User / Actor Accounts');
    analysis.iocs.actors.slice(0, 30).forEach((a) => lines.push('- `' + a.value + '` (' + a.count + ' events)'));
    lines.push('');
    lines.push('### Flagged Event Timeline');
    analysis.records.filter((r) => r.detections.length > 0).slice(0, 60).forEach((r) => {
      lines.push('- `' + r.timestamp + '` | **' + r.maxSeverity.toUpperCase() + '** [' + r.detections.join(',') + '] | `' + r.actor + '` | `' + r.operation + '` | IP `' + fmt(r.clientIp || 'N/A') + '` | ' + fmt(r.target || r.status));
    });

    return lines.join('\n');
  }

  return {
    RECORD_TYPES: RECORD_TYPES,
    ENTRA_ERROR_CODES: ENTRA_ERROR_CODES,
    RULE_PACKS: RULE_PACKS,
    DETECTION_RULES: DETECTION_RULES,
    defang: defang,
    parseCsv: parseCsv,
    flattenObject: flattenObject,
    analyzeLogs: analyzeLogs,
    toFlattenedCsv: toFlattenedCsv,
    toKqlPack: toKqlPack,
    toMarkdownReport: toMarkdownReport
  };
}));

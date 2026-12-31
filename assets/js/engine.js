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
    34: 'ThreatFinder',
    50: 'ExchangeItemAggregated',
    63: 'DLPEndpoint',
    64: 'AirInvestigation',
    65: 'Quarantine',
    66: 'MicrosoftForms',
    68: 'ComplianceSupervisionExchange',
    69: 'CustomerKeyServiceEncryption',
    93: 'AipDiscover',
    94: 'AipSensitivityLabelAction',
    95: 'AipProtectionAction',
    96: 'AipFileDeleted',
    97: 'AipHeartBeat',
    100: 'OnPremisesSharePointScannerDlp',
    101: 'ExchangeSearch',
    109: 'MipExactDataMatch',
    113: 'MS365DCustomDetection',
    261: 'CopilotInteraction'
  };

  const ENTRA_ERROR_CODES = {
    0: 'Success',
    500011: 'Resource principal not found',
    500014: 'Service principal disabled in tenant',
    50005: 'Device platform not supported by Conditional Access',
    50011: 'Redirect URI mismatch',
    50013: 'Invalid token or SAML assertion',
    500133: 'Token lifetime / clock skew error',
    50014: 'Guest account absent or invite pending',
    50020: 'Unauthorized external guest',
    50034: 'User account does not exist',
    50053: 'Account locked (Smart Lockout)',
    50055: 'Password expired',
    50056: 'Invalid or null password',
    50057: 'User account disabled',
    50058: 'Silent sign-in user action needed',
    50059: 'Missing tenant realm information',
    50072: 'MFA enrollment required',
    50074: 'Strong authentication (MFA) required',
    50076: 'MFA required due to location/risk policy',
    50078: 'MFA expired; re-authentication required',
    50079: 'User required to register security info',
    50089: 'Flow token expired',
    50097: 'Device authentication required',
    50105: 'User not assigned to application',
    50125: 'Password reset / registration interrupt',
    50126: 'Invalid username or password',
    50121: 'Authentication failed or declined',
    500121: 'MFA challenge declined or failed',
    50128: 'Invalid domain name or missing tenant identifier',
    50131: 'Conditional Access evaluation error',
    50132: 'Session invalid after password change or expiration',
    50133: 'Session revoked / not valid',
    50140: 'Keep me signed in interrupt',
    50143: 'Session tenant mismatch with domain hint',
    50144: 'On-premises AD password expired',
    50148: 'PKCE code_verifier mismatch',
    50155: 'Device authentication failed',
    50158: 'External security challenge required',
    50173: 'Fresh token revoked after password reset',
    50177: 'External challenge unsupported (PTA)',
    50199: 'CmsiInterrupt session prompt',
    53000: 'Compliant device required',
    53001: 'Hybrid/domain joined device required',
    53002: 'Intune managed app required',
    53003: 'Blocked by Conditional Access',
    530032: 'Blocked by Conditional Access security policy',
    530034: 'Delegated admin blocked (suspicious activity)',
    530035: 'Blocked by Security Defaults',
    53004: 'MFA proof-up blocked due to risk',
    65001: 'Missing OAuth user/admin consent',
    65004: 'User declined OAuth consent',
    650057: 'Invalid resource / API not in app permissions',
    7000112: 'Application service principal disabled in tenant',
    700016: 'Application not found in directory',
    7000215: 'Invalid client secret provided',
    7000222: 'Expired client secret or certificate',
    7000229: 'Client application missing service principal',
    700082: 'Refresh token expired due to inactivity',
    700084: 'Refresh token expired',
    70011: 'Invalid OAuth scope requested',
    70016: 'Device code authorization pending',
    70043: 'Token failed Conditional Access sign-in frequency',
    70044: 'Session control max age expired',
    90002: 'Invalid tenant name or ID',
    9002313: 'Invalid or malformed OAuth request',
    900561: 'Endpoint expects POST request',
    90072: 'External account absent in target tenant'
  };

  const RULE_PACKS = [
    { id: 'core', label: 'Core BEC & AiTM', count: 12 },
    { id: 'exchange', label: 'Exchange Online', count: 30 },
    { id: 'entra', label: 'Entra ID & AADSTS', count: 32 },
    { id: 'oauth', label: 'OAuth & Persistence', count: 30 },
    { id: 'collab', label: 'SharePoint & Teams', count: 26 },
    { id: 'purview', label: 'DLP, Labels & eDiscovery', count: 20 },
    { id: 'power', label: 'Power Platform & Copilot', count: 12 },
    { id: 'xdr', label: 'Defender XDR', count: 20 },
    { id: 'graph', label: 'Graph API & Intune', count: 15 },
    { id: 'identity_gov', label: 'Identity Gov & Chains', count: 13 },
    { id: 'ai_agents', label: 'AI, Agents & Passkeys', count: 10 }
  ];

  const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, hunting: 1, clean: 0 };

  const HIGH_RISK_SCOPES_RE = /(mail\.readwrite|mail\.send|files\.readwrite\.all|rolemanagement\.readwrite\.directory|approleassignment\.readwrite\.all|application\.readwrite\.all|directory\.readwrite\.all|policy\.readwrite\.conditionalaccess|mailboxsettings\.readwrite|sites\.fullcontrol\.all)/i;
  const LEGACY_APP_RE = /^(imap4|pop3|smtp|authenticated smtp|exchange activesync|other clients)$/;
  const LEGACY_UA_RE = /(imap|pop3|smtpauth|legacyauth)/i;
  const SCRIPT_UA_RE = /(python-requests|python\/|axios\/|node-fetch|go-http-client|curl\/|boto3|postmanruntime|powershell|edge\/18\.|msie |libwww|wget\/|okhttp\/)/i;
  const RECON_KW_RE = /\b(wire|invoice|bank|ach|iban|routing|password|credential|mfa|payroll|payment|swift|remittance|secret|token)\b/i;
  const INBOX_STEALTH_FOLDER_RE = /(rss feeds|rss subscriptions|conversation history|deleted items|junk email)/i;
  const INBOX_HIDDEN_NAME_RE = /^\.{1,2}$/;
  const INBOX_UPDATE_TRUTHY_RE = /(?:deletemessage|markasread)["'\s:=]+(?:true|1|yes)/i;
  const INBOX_UPDATE_FWD_RE = /(?:forwardto|redirectto|forwardasattachmentto)["'\s:=]+(?!false\b|null\b|none\b|\[\]|""|'')[^\s"',;}\]]+/i;
  const NON_URL_FILE_EXT_SET = new Set([
    'xlsx', 'xls', 'xlsm', 'csv', 'tsv', 'txt', 'pdf', 'docx', 'doc', 'docm', 'pptx', 'ppt',
    'json', 'jsonl', 'xml', 'yaml', 'yml', 'ini', 'cfg', 'log', 'md', 'kql', 'eml', 'msg', 'pst', 'ost',
    'rtf', 'odt', 'ods', 'iso', 'vhd', 'vhdx', 'img', 'lnk', 'jse', 'vbs', 'vbe', 'wsf', 'hta',
    'ps1', 'psm1', 'bat', 'cmd', 'scr', 'exe', 'dll', 'one', 'chm', 'msi', 'rar', '7z', 'gz', 'tar', 'zip',
    'html', 'htm', 'svg', 'png', 'jpg', 'jpeg', 'gif', 'webp', 'bmp', 'ico', 'wav', 'mp3', 'mp4', 'mkv', 'avi',
    'bin', 'locked', 'encrypted', 'enc', 'crypt', 'lockbit', 'akira', 'blackcat', 'ryuk', 'conti', 'revil',
    'wannacry', 'hive', 'crypted'
  ]);
  const DEFANG_CSV_KEY_RE = /(?:^|\.)(?:clientip|clientipaddress|actoripaddress|ipaddress|senderipv4|url|requesturi|siteurl|urlchain|forwardto|redirectto|forwardingsmtpaddress|forwardingaddress|objectid)$/i;
  const PRIVATE_IP_RE = /^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.|::1$)/;
  const LOOPBACK_IP_RE = /^(127\.|::1$)/;
  const DOC_IP_RE = /^(192\.0\.2\.|198\.51\.100\.|203\.0\.113\.)/;
  const BREAK_GLASS_RE = /(break[\s._-]?glass|emergency[\s._-]?(?:admin|access)|^bg[\s._-]?admin)/i;
  const SUSPICIOUS_PROC_RE = /(powershell.*(?:-enc|-encodedcommand|frombase64string|downloadstring|iex\b)|cmd\.exe.*\/c.*curl|mshta\.exe|rundll32\.exe.*http|certutil\.exe.*-urlcache|bitsadmin.*\/transfer|rclone\.exe)/i;
  const GRAPH_DIR_DUMP_RE = /\/(users|groups|directoryobjects|devices)(?:\/|\?|$)/i;
  const GRAPH_SEC_RECON_RE = /\/(auditlogs|security\/alerts|security\/incidents|reports\/|identityprotection\/)/i;
  const KILLCHAIN_ORDER = ['Reconnaissance', 'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation', 'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement', 'Collection', 'Exfiltration', 'Impact'];

  function classifyIp(rawIp) {
    const ip = cleanIp(rawIp);
    if (!ip) return '';
    if (LOOPBACK_IP_RE.test(ip)) return 'Loopback';
    if (PRIVATE_IP_RE.test(ip)) return 'Private (RFC1918)';
    if (DOC_IP_RE.test(ip)) return 'Documentation (RFC5737)';
    return 'External Public';
  }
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

  // 220 Verified, Deterministic, Non-Overlapping Detection Rules (AV-001 to AV-220)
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
      guide: 'intune-compliance-policy-tampering-logs' },

    // === EXCHANGE ONLINE EXPANSION (8: AV-109..AV-116) ===
    { id: 'AV-109', pack: 'exchange', severity: 'medium', mitre: 'T1070', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Mailbox Bulk MoveToDeletedItems / SoftDelete',
      description: 'MoveToDeletedItems or SoftDelete removed emails (often phishing replies, wire confirmations, or alert notifications) to hide BEC activity.',
      fpNote: 'Routine user inbox cleanup or scheduled mail archiving.',
      remediation: 'Inspect Folder.Path and ClientInfoString; recover items from Recoverable Items before retention expiry.',
      kql: 'OfficeActivity | where Operation in ("MoveToDeletedItems","SoftDelete") | summarize Del=count() by UserId, ClientIPAddress',
      guide: 'movetodeleteditems-exchange-audit-forensics' },
    { id: 'AV-110', pack: 'exchange', severity: 'high', mitre: 'T1534', tactic: 'Lateral Movement', sources: ['Purview UAL'],
      title: 'Exchange SendAs or SendOnBehalf Spoofing',
      description: 'SendAs or SendOnBehalf event shows one mailbox transmitting messages impersonating another identity (common in executive/AP BEC).',
      fpNote: 'Authorized executive assistants or shared customer-support mailboxes.',
      remediation: 'Confirm delegation authorization and inspect Message Trace for external recipients or payment lures.',
      kql: 'OfficeActivity | where Operation in ("SendAs","SendOnBehalf") | project TimeGenerated, UserId, MailboxOwnerUPN, ClientIPAddress, Item',
      guide: 'exchange-online-sendas-and-sendonbehalf-abuse-in-audit-logs' },
    { id: 'AV-111', pack: 'exchange', severity: 'high', mitre: 'T1098', tactic: 'Persistence', sources: ['Purview UAL'],
      title: 'Distribution Group Member Added (BEC Blast/Access)',
      description: 'Add-DistributionGroupMember or Update-DistributionGroupMember altered distribution list membership (e.g., Finance, HR, All-Staff).',
      fpNote: 'Routine HR/IT onboarding into departmental distribution lists.',
      remediation: 'Verify added member is internal and authorized; remove unauthorized external contacts immediately.',
      kql: 'OfficeActivity | where Operation in ("Add-DistributionGroupMember","Update-DistributionGroupMember")',
      guide: 'add-distributiongroupmember-bec-audit-logs' },
    { id: 'AV-112', pack: 'exchange', severity: 'high', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Distribution Group Moderation or Restriction Weakened',
      description: 'Set-DistributionGroup modified moderation, RequireSenderAuthenticationEnabled, or external sender permissions.',
      fpNote: 'IT enabling external submissions on a public contact list.',
      remediation: 'Compare Parameters for RequireSenderAuthenticationEnabled=False or removed ModeratedBy controls.',
      kql: 'OfficeActivity | where Operation == "Set-DistributionGroup"',
      guide: 'set-distributiongroup-moderation-bypass-ual' },
    { id: 'AV-113', pack: 'exchange', severity: 'high', mitre: 'T1114.003', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'MailUser External Forwarding Modified (Set-MailUser)',
      description: 'Set-MailUser updated ExternalEmailAddress or forwarding attributes on a mail-enabled contact/user object.',
      fpNote: 'Approved contractor forwarding or tenant-to-tenant migration routing.',
      remediation: 'Inspect modified ExternalEmailAddress and revert unauthorized external redirects.',
      kql: 'OfficeActivity | where Operation == "Set-MailUser"',
      guide: 'set-mailuser-external-forwarding-audit-logs' },
    { id: 'AV-114', pack: 'exchange', severity: 'medium', mitre: 'T1098', tactic: 'Persistence', sources: ['Purview UAL'],
      title: 'Dynamic Distribution Group Created or Modified',
      description: 'New-DynamicDistributionGroup or Set-DynamicDistributionGroup altered query-based mail routing across tenant recipients.',
      fpNote: 'Authorized HR/IT automation updating dynamic department lists.',
      remediation: 'Review RecipientFilter for overly broad or external target scopes.',
      kql: 'OfficeActivity | where Operation in ("New-DynamicDistributionGroup","Set-DynamicDistributionGroup")',
      guide: 'dynamic-distribution-group-bec-audit-logs' },
    { id: 'AV-115', pack: 'exchange', severity: 'high', mitre: 'T1114.002', tactic: 'Collection', sources: ['Purview UAL'],
      title: 'Legacy Search-Mailbox or Search-MailboxAuditLog',
      description: 'PowerShell Search-Mailbox or Search-MailboxAuditLog executed—signals direct admin mailbox keyword sweeping or audit reconnaissance.',
      fpNote: 'Approved IT migration or incident-response scoping.',
      remediation: 'Validate calling admin session IP and confirm SearchQuery target mailbox scope.',
      kql: 'OfficeActivity | where Operation in ("Search-Mailbox","Search-MailboxAuditLog")',
      guide: 'exchange-default-mailbox-audit-actions' },
    { id: 'AV-116', pack: 'exchange', severity: 'critical', mitre: 'T1114.002', tactic: 'Collection', sources: ['Purview UAL'],
      title: 'MailItemsAccessed Throttled (Forensic Visibility Gap)',
      description: 'MailItemsAccessed logged IsThrottled=True—meaning >1,000 mail item binds occurred in 24h and granular message IDs paused logging.',
      fpNote: 'Large mail syncs after new Outlook profile setup or approved backup jobs.',
      remediation: 'Assume potential mass mailbox exposure for that window; inspect ClientIP, ClientInfoString, and AppId.',
      kql: 'OfficeActivity | where Operation == "MailItemsAccessed" and OperationProperties has "IsThrottled" and OperationProperties has "True"',
      guide: 'mailitemsaccessed-isthrottled-gap-analysis' },

    // === ENTRA ID & AADSTS EXPANSION (10: AV-117..AV-126) ===
    { id: 'AV-117', pack: 'entra', severity: 'high', mitre: 'T1528', tactic: 'Initial Access', sources: ['Entra Sign-In'],
      title: 'OAuth Redirect URI Mismatch (AADSTS50011)',
      description: 'AADSTS50011 indicates an authorization request supplied an unregistered Reply URL—seen in OAuth hijack probing and phishing misconfigs.',
      fpNote: 'Developer testing staging callback URLs not yet registered.',
      remediation: 'Inspect AppId, calling IP, and redirect URI pattern for unknown external domains.',
      kql: 'SigninLogs | where ResultType == "50011"',
      guide: 'aadsts50011-redirect-uri-mismatch-oauth-logs' },
    { id: 'AV-118', pack: 'entra', severity: 'medium', mitre: 'T1526', tactic: 'Discovery', sources: ['Entra Sign-In'],
      title: 'Resource Principal Not Found Probe (AADSTS500011/500014)',
      description: 'AADSTS500011 (principal not found) or AADSTS500014 (disabled service principal) reveals probing against disabled or missing SaaS resources.',
      fpNote: 'Expired SaaS subscriptions or legacy app bookmark traffic.',
      remediation: 'Group by IP/UserAgent to separate automated tenant reconnaissance from stale configs.',
      kql: 'SigninLogs | where ResultType in ("500011","500014")',
      guide: 'aadsts500011-resource-principal-not-found' },
    { id: 'AV-119', pack: 'entra', severity: 'medium', mitre: 'T1539', tactic: 'Lateral Movement', sources: ['Entra Sign-In'],
      title: 'Silent Sign-In Token Interrupt (AADSTS50058)',
      description: 'AADSTS50058 signals a silent/cookie token request failed needing interactive auth—useful for tracing stolen cookie expiry probes.',
      fpNote: 'Normal browser session timeouts across SSO tabs.',
      remediation: 'Correlate spikes from foreign IPs/ASNs with prior AiTM phishing clicks.',
      kql: 'SigninLogs | where ResultType == "50058"',
      guide: 'aadsts50058-silent-signin-token-forensics' },
    { id: 'AV-120', pack: 'entra', severity: 'high', mitre: 'T1098.005', tactic: 'Persistence', sources: ['Entra Sign-In'],
      title: 'MFA / Security Info Enrollment Gate Hit (50072/50079)',
      description: 'Valid primary password hit AADSTS50072 or AADSTS50079 (required MFA setup)—high risk of attacker registering their own MFA first.',
      fpNote: 'Legitimate new hire first-day enrollment.',
      remediation: 'Verify unfamiliar IPs out-of-band immediately; block enrollment outside trusted networks via CA.',
      kql: 'SigninLogs | where ResultType in ("50072","50079")',
      guide: 'aadsts50079-security-info-registration-gate' },
    { id: 'AV-121', pack: 'entra', severity: 'critical', mitre: 'T1098.005', tactic: 'Persistence', sources: ['Entra Sign-In'],
      title: 'MFA Proof-Up Blocked Due to Risk (AADSTS53004)',
      description: 'Entra ID blocked security-info/MFA registration because the sign-in carried elevated risk (strong attacker takeover indicator).',
      fpNote: 'Rare; traveling employee with VPN activating first-time MFA setup.',
      remediation: 'Assume password is compromised; reset password, revoke tokens, and check registered MFA methods.',
      kql: 'SigninLogs | where ResultType == "53004"',
      guide: 'investigating-unauthorized-mfa-registration-security-info-changes' },
    { id: 'AV-122', pack: 'entra', severity: 'high', mitre: 'T1528', tactic: 'Credential Access', sources: ['Entra Sign-In'],
      title: 'OAuth Consent Missing or Declined (65001/65004)',
      description: 'AADSTS65001 (consent missing) or AADSTS65004 (user declined) tracks attempted illicit OAuth consent phishing grants.',
      fpNote: 'Internal users testing unapproved productivity apps.',
      remediation: 'Inspect AppDisplayName and ClientId; block malicious multi-tenant apps tenant-wide.',
      kql: 'SigninLogs | where ResultType in ("65001","65004")',
      guide: 'aadsts65001-oauth-consent-missing-entra-logs' },
    { id: 'AV-123', pack: 'entra', severity: 'high', mitre: 'T1528', tactic: 'Privilege Escalation', sources: ['Entra Sign-In'],
      title: 'Invalid OAuth Scope Requested (AADSTS70011)',
      description: 'Application requested an invalid or unauthorized OAuth scope—common when attackers reuse stolen client IDs with Graph scope guesses.',
      fpNote: 'Developer misconfiguring API permission names during rollout.',
      remediation: 'Correlate calling IP and AppId against service principal sign-in baselines.',
      kql: 'SigninLogs | where ResultType == "70011"',
      guide: 'aadsts70011-invalid-oauth-scope-abuse-hunting' },
    { id: 'AV-124', pack: 'entra', severity: 'medium', mitre: 'T1550', tactic: 'Defense Evasion', sources: ['Entra Sign-In'],
      title: 'Device Authentication Required / Failed (50097/50155)',
      description: 'AADSTS50097 or AADSTS50155 fired when device cert/PRT authentication was missing or failed against Conditional Access.',
      fpNote: 'Corporate laptop certificate renewal or unmanaged mobile access.',
      remediation: 'Investigate foreign/VPS IPs triggering repeated 50155 failures.',
      kql: 'SigninLogs | where ResultType in ("50097","50155")',
      guide: 'aadsts50097-device-auth-required-entra-logs' },
    { id: 'AV-125', pack: 'entra', severity: 'critical', mitre: 'T1078.004', tactic: 'Initial Access', sources: ['Entra Sign-In'],
      title: 'ROPC Direct Password Grant Flow Detected',
      description: 'Sign-in used Resource Owner Password Credentials (ROPC / grant_type=password), bypassing browser-based interactive MFA.',
      fpNote: 'Legacy automated test harnesses (strongly recommended to deprecate).',
      remediation: 'Migrate calling app to OAuth auth-code + PKCE or Managed Identity and rotate exposed credentials.',
      kql: 'SigninLogs | where AuthenticationRequirement == "singleFactorAuthentication" and OriginalTransferMethod has "password"',
      guide: 'ropc-resource-owner-password-grant-hunting' },
    { id: 'AV-126', pack: 'entra', severity: 'medium', mitre: 'T1550.001', tactic: 'Lateral Movement', sources: ['Entra Sign-In'],
      title: 'Refresh Token Expired or Clock-Skew Error (700084/500133)',
      description: 'AADSTS700084 (refresh token expired) or AADSTS500133 (STS token lifetime/clock skew) spotted—useful when tracking stale stolen token replay.',
      fpNote: 'Workstations with drifted NTP clocks or long-idle sessions.',
      remediation: 'Verify whether external ASNs are still attempting to replay expired tokens.',
      kql: 'SigninLogs | where ResultType in ("700084","500133")',
      guide: 'aadsts700082-expired-refresh-token-entra-logs' },

    // === OAUTH & IDENTITY PERSISTENCE EXPANSION (10: AV-127..AV-136) ===
    { id: 'AV-127', pack: 'oauth', severity: 'high', mitre: 'T1136.003', tactic: 'Persistence', sources: ['Entra Audit'],
      title: 'Service Principal Created (Add service principal)',
      description: 'New Enterprise Application / Service Principal instantiated in the directory—monitor before secrets or app roles are attached.',
      fpNote: 'Standard SaaS gallery onboarding or developer deployments.',
      remediation: 'Confirm initiating admin, verified publisher status, and assigned API scopes.',
      kql: 'AuditLogs | where OperationName == "Add service principal"',
      guide: 'add-service-principal-persistence-entra-logs' },
    { id: 'AV-128', pack: 'oauth', severity: 'high', mitre: 'T1528', tactic: 'Credential Access', sources: ['Entra Audit'],
      title: 'Delegated OAuth Permission Grant Added',
      description: 'Add delegated permission grant authorized an app to act on behalf of one or all users via OAuth scopes.',
      fpNote: 'Approved admin-consented enterprise applications.',
      remediation: 'Review Scope claim in TargetResources/ModifiedProperties; revoke overly broad Mail/Files grants.',
      kql: 'AuditLogs | where OperationName == "Add delegated permission grant"',
      guide: 'add-delegated-permission-grant-entra-logs' },
    { id: 'AV-129', pack: 'oauth', severity: 'medium', mitre: 'T1070', tactic: 'Defense Evasion', sources: ['Entra Audit'],
      title: 'OAuth2PermissionGrant Removed (Cleanup / Revocation)',
      description: 'Remove OAuth2PermissionGrant revoked an app grant—either legitimate SOC containment or attacker erasing tracks.',
      fpNote: 'SOC remediation or app decommissioning.',
      remediation: 'Confirm revocation originated from an authorized incident ticket or IT admin.',
      kql: 'AuditLogs | where OperationName in ("Remove OAuth2PermissionGrant","Remove delegated permission grant")',
      guide: 'remove-oauth2permissiongrant-remediation-audit' },
    { id: 'AV-130', pack: 'oauth', severity: 'medium', mitre: 'T1098', tactic: 'Privilege Escalation', sources: ['Entra Audit'],
      title: 'App Role Assignment Granted to User',
      description: 'Add app role assignment grant to user assigned a user to an Enterprise Application role (e.g., high-value SaaS admin).',
      fpNote: 'Normal SSO access provisioning via ITSM.',
      remediation: 'Verify target app sensitivity and assigned role tier.',
      kql: 'AuditLogs | where OperationName == "Add app role assignment grant to user"',
      guide: 'add-app-role-assignment-user-entra-logs' },
    { id: 'AV-131', pack: 'oauth', severity: 'critical', mitre: 'T1098.001', tactic: 'Privilege Escalation', sources: ['Entra Audit'],
      title: 'App-Only Role Assigned to Service Principal',
      description: 'Add app role assignment to service principal grants daemon tenant-wide permissions (no user context needed, survives password resets).',
      fpNote: 'Change-controlled backup, SIEM, or automation daemon deployment.',
      remediation: 'Audit granted AppRole (e.g., Mail.ReadWrite, RoleManagement.ReadWrite.Directory) and revoke if unapproved.',
      kql: 'AuditLogs | where OperationName == "Add app role assignment to service principal"',
      guide: 'add-app-role-assignment-service-principal' },
    { id: 'AV-132', pack: 'oauth', severity: 'critical', mitre: 'T1098.005', tactic: 'Persistence', sources: ['Entra Audit'],
      title: 'Admin Security Info or Temporary Access Pass (TAP) Issued',
      description: 'Admin registered security info or Temporary Access Pass created—high-value vector abused in helpdesk social engineering (e.g., Scattered Spider).',
      fpNote: 'Verified helpdesk onboarding or lost-hardware recovery.',
      remediation: 'Confirm ITSM ticket and identity-verification call log; revoke unauthorized TAPs immediately.',
      kql: 'AuditLogs | where OperationName == "Admin registered security info" or ResultReason has "temporary access pass"',
      guide: 'temporary-access-pass-tap-abuse-forensics' },
    { id: 'AV-133', pack: 'oauth', severity: 'critical', mitre: 'T1556.006', tactic: 'Defense Evasion', sources: ['Entra Audit'],
      title: 'MFA / Security Info Method Deleted (Downgrade Risk)',
      description: 'Admin or user deleted a registered security info method (FIDO2, Authenticator, phone)—potential attacker stripping victim MFA controls.',
      fpNote: 'User retiring an old phone after adding a replacement.',
      remediation: 'Confirm another phishing-resistant method remains and validate initiator session IP.',
      kql: 'AuditLogs | where OperationName in ("Admin deleted security info","User deleted security info")',
      guide: 'kql-mfa-method-downgrade-detection-kql' },
    { id: 'AV-134', pack: 'oauth', severity: 'critical', mitre: 'T1098.001', tactic: 'Persistence', sources: ['Entra Audit'],
      title: 'Workload Identity Federation Credential Modified',
      description: 'Federated identity credential added or updated on an app/managed identity—enables secretless external OIDC token minting.',
      fpNote: 'Approved GitHub Actions / AKS / Terraform OIDC setup.',
      remediation: 'Validate external issuer, subject (repo/branch), and audience strictly match approved CI/CD pipelines.',
      kql: 'AuditLogs | where OperationName has_any ("federated identity credential","Certificates and secrets") and ModifiedProperties has "FederatedIdentityCredentials"',
      guide: 'workload-identity-federation-backdoor-entra' },
    { id: 'AV-135', pack: 'oauth', severity: 'medium', mitre: 'T1550', tactic: 'Defense Evasion', sources: ['Entra Audit'],
      title: 'StsRefreshTokensValidFrom Updated (Session Revocation)',
      description: 'Refresh token validity epoch updated via Revoke Sessions / Sign out everywhere—track during containment or attacker lockouts.',
      fpNote: 'Expected during SOC containment or password resets.',
      remediation: 'Confirm revocation succeeded and verify zero post-revocation token successes in SigninLogs.',
      kql: 'AuditLogs | where OperationName has "StsRefreshTokenValidFrom"',
      guide: 'update-stsrefreshtokenvalidfrom-audit-logs' },
    { id: 'AV-136', pack: 'oauth', severity: 'high', mitre: 'T1556', tactic: 'Defense Evasion', sources: ['Entra Audit'],
      title: 'Custom Security Attribute Modified (CA Filter Bypass)',
      description: 'AttributeManagement updated custom security attributes or definitions—used to bypass Conditional Access filters targeting app/user tags.',
      fpNote: 'Authorized attribute-based access control (ABAC) administration.',
      remediation: 'Inspect ModifiedProperties and verify attribute-scoped CA policies were not bypassed.',
      kql: 'AuditLogs | where Category == "AttributeManagement" or OperationName has "custom security attribute"',
      guide: 'entra-role-attribute-assignment-admin' },

    // === SHAREPOINT, ONEDRIVE & TEAMS EXPANSION (10: AV-137..AV-146) ===
    { id: 'AV-137', pack: 'collab', severity: 'critical', mitre: 'T1204', tactic: 'Execution', sources: ['Purview UAL'],
      title: 'SharePoint / OneDrive Malware Detected (FileMalwareDetected)',
      description: 'Microsoft 365 AV engine detected malware in an uploaded or stored SharePoint/OneDrive file.',
      fpNote: 'EICAR test file uploaded during approved security validation.',
      remediation: 'Identify uploader IP/UPN, verify quarantine block, and check FileDownloaded/Sharing events prior to detection.',
      kql: 'OfficeActivity | where Operation == "FileMalwareDetected"',
      guide: 'defender-safe-attachments-audit-kql' },
    { id: 'AV-138', pack: 'collab', severity: 'high', mitre: 'T1530', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'Company-Wide Sharing Link Created or Used',
      description: 'CompanyLinkCreated or CompanyLinkUsed exposed SharePoint/OneDrive documents broadly across the entire organization.',
      fpNote: 'Internal HR policies or company-wide announcements.',
      remediation: 'Audit sensitive sites (Finance/Legal/Exec) and narrow link scope to specific named recipients.',
      kql: 'OfficeActivity | where Operation in ("CompanyLinkCreated","CompanyLinkUsed")',
      guide: 'companylinkcreated-sharepoint-oversharing' },
    { id: 'AV-139', pack: 'collab', severity: 'medium', mitre: 'T1567', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'External Specific-People Link Created or Used',
      description: 'SecureLinkCreated or SecureLinkUsed shared documents with specified external recipients via tokenized link.',
      fpNote: 'Routine B2B vendor or client file exchange.',
      remediation: 'Inspect TargetUserOrGroupName domains for personal webmail or lookalike domains.',
      kql: 'OfficeActivity | where Operation in ("SecureLinkCreated","SecureLinkUsed")',
      guide: 'securelinkcreated-external-sharing-forensics' },
    { id: 'AV-140', pack: 'collab', severity: 'critical', mitre: 'T1485', tactic: 'Impact', sources: ['Purview UAL'],
      title: 'Second-Stage Recycle Bin Purge (Permanent Deletion)',
      description: 'FileDeletedSecondStageRecycleBin permanently purged SharePoint/OneDrive items past normal user recovery.',
      fpNote: 'Storage quota cleanup approved by site collection admins.',
      remediation: 'Check Purview retention holds for recovery and investigate initiator session.',
      kql: 'OfficeActivity | where Operation == "FileDeletedSecondStageRecycleBin"',
      guide: 'filedeletedsecondstagerecyclebin-purge-logs' },
    { id: 'AV-141', pack: 'collab', severity: 'high', mitre: 'T1565', tactic: 'Impact', sources: ['Purview UAL'],
      title: 'SharePoint File Version History Tampered or Deleted',
      description: 'FileVersionsAllDeleted or high-volume FileModifiedExtended suggests tampering or erasing clean rollback versions prior to ransomware.',
      fpNote: 'Automated version-limit cleanup jobs.',
      remediation: 'Verify Preservation Hold Library integrity and isolate suspect sync endpoints.',
      kql: 'OfficeActivity | where Operation in ("FileVersionsAllDeleted","FileModifiedExtended")',
      guide: 'filemodifiedextended-version-tampering-logs' },
    { id: 'AV-142', pack: 'collab', severity: 'medium', mitre: 'T1078', tactic: 'Privilege Escalation', sources: ['Purview UAL'],
      title: 'SharePoint Access Request Approved',
      description: 'AccessRequestApproved granted access to a restricted site/document library—monitor for unexpected self- or cross-team approvals.',
      fpNote: 'Routine site-owner access approval.',
      remediation: 'Validate approver identity and requested folder sensitivity.',
      kql: 'OfficeActivity | where Operation == "AccessRequestApproved"',
      guide: 'accessrequestapproved-sharepoint-audit-logs' },
    { id: 'AV-143', pack: 'collab', severity: 'medium', mitre: 'T1074', tactic: 'Collection', sources: ['Purview UAL'],
      title: 'Shadow Team or Channel Created',
      description: 'TeamCreated or ChannelAdded created new collaboration workspaces that may stage exfiltrated data or external guests.',
      fpNote: 'Standard project kickoff workflows.',
      remediation: 'Check external guest count and linked SharePoint sharing settings.',
      kql: 'OfficeActivity | where Workload == "MicrosoftTeams" and Operation in ("TeamCreated","ChannelAdded")',
      guide: 'teams-teamcreated-shadow-team-detection' },
    { id: 'AV-144', pack: 'collab', severity: 'medium', mitre: 'T1565', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Teams Message Edited or Deleted (Evidence Alteration)',
      description: 'Teams MessageEdited or MessageDeleted modified conversation history—check during social-engineering or vishing investigations.',
      fpNote: 'Normal typo corrections by users.',
      remediation: 'Review Teams eDiscovery Substrate preservation copies if account is under investigation.',
      kql: 'OfficeActivity | where Workload == "MicrosoftTeams" and Operation in ("MessageEdited","MessageDeleted")',
      guide: 'teams-messageedited-evidence-alteration' },
    { id: 'AV-145', pack: 'collab', severity: 'high', mitre: 'T1566', tactic: 'Initial Access', sources: ['Purview UAL'],
      title: 'Teams External Call / Meeting Vishing Indicator',
      description: 'Teams CallDetail or MeetingDetail involved external/anonymous callers—common vector in modern IT-helpdesk vishing campaigns.',
      fpNote: 'Routine external customer or vendor meetings.',
      remediation: 'Correlate call timestamps with subsequent TAP issuance, MFA changes, or Quick Assist/RMM installs.',
      kql: 'OfficeActivity | where Workload == "MicrosoftTeams" and Operation in ("CallDetail","MeetingDetail")',
      guide: 'teams-calldetail-vishing-audit-forensics' },
    { id: 'AV-146', pack: 'collab', severity: 'high', mitre: 'T1105', tactic: 'Execution', sources: ['Purview UAL'],
      title: 'SharePoint Bulk File Upload Burst (>= 5)',
      description: 'Single actor executed 5+ FileUploaded events—can indicate malware/phishing HTML staging or mass OneDrive drop.',
      fpNote: 'Legitimate batch upload of project assets.',
      remediation: 'Inspect SourceFileName extensions (.html, .svg, .iso, .zip, .lnk) and sharing links.',
      kql: 'OfficeActivity | where Operation == "FileUploaded" | summarize Up=count() by UserId | where Up >= 5',
      guide: 'fileuploaded-sharepoint-malware-staging-logs' },

    // === PURVIEW DLP, LABELS & eDISCOVERY EXPANSION (8: AV-147..AV-154) ===
    { id: 'AV-147', pack: 'purview', severity: 'critical', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Purview DLP Policy Created, Modified, or Deleted',
      description: 'New/Set/Remove-DlpCompliancePolicy altered tenant Data Loss Prevention enforcement or disabled protection across workloads.',
      fpNote: 'Planned Purview DLP rollout or change-ticketed tuning.',
      remediation: 'Inspect Parameters for Mode=Disable or Workload removal and confirm change approval.',
      kql: 'OfficeActivity | where Operation in ("New-DlpCompliancePolicy","Set-DlpCompliancePolicy","Remove-DlpCompliancePolicy")',
      guide: 'purview-dlpinfo-telemetry-audit-guide' },
    { id: 'AV-148', pack: 'purview', severity: 'high', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Purview DLP Rule Modified or Deleted',
      description: 'New/Set/Remove-DlpComplianceRule modified blocking thresholds, override rights, or sensitive info detectors.',
      fpNote: 'Routine compliance rule calibration.',
      remediation: 'Compare ModifiedParameters for BlockAccess removal or Disabled=True.',
      kql: 'OfficeActivity | where Operation in ("New-DlpComplianceRule","Set-DlpComplianceRule","Remove-DlpComplianceRule")',
      guide: 'exchange-dlp-email-exfil-investigation' },
    { id: 'AV-149', pack: 'purview', severity: 'critical', mitre: 'T1485', tactic: 'Impact', sources: ['Purview UAL'],
      title: 'ComplianceSearchAction Purge or Export Executed',
      description: 'New-ComplianceSearchAction executed with Purge (HardDelete/SoftDelete) or Export—high-impact email destruction or bulk exfil.',
      fpNote: 'Approved phishing remediation ZAP or Legal eDiscovery export.',
      remediation: 'Confirm SearchName, Action (Purge vs Export), and calling admin session IP.',
      kql: 'OfficeActivity | where Operation == "New-ComplianceSearchAction" and Parameters has_any ("Purge","Export")',
      guide: 'new-compliancesearchaction-purge-abuse' },
    { id: 'AV-150', pack: 'purview', severity: 'high', mitre: 'T1052.001', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'Endpoint DLP Copy to Removable Media (USB)',
      description: 'FileCopiedToRemovableMedia recorded sensitive data copied from a managed device onto external USB/storage media.',
      fpNote: 'Authorized field engineering or offline backup procedures.',
      remediation: 'Verify device encryption, user business need, and sensitive classification label.',
      kql: 'OfficeActivity | where Operation == "FileCopiedToRemovableMedia"',
      guide: 'endpoint-dlp-removable-media-forensics' },
    { id: 'AV-151', pack: 'purview', severity: 'high', mitre: 'T1567.002', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'Endpoint DLP Unapproved Cloud Upload',
      description: 'FileUploadedToCloud recorded sensitive files uploaded to external web/cloud destinations (Dropbox, personal Drive, etc.).',
      fpNote: 'Approved vendor portals or authorized SaaS apps.',
      remediation: 'Inspect TargetDomain/TargetUrl and sensitive information type matches.',
      kql: 'OfficeActivity | where Operation == "FileUploadedToCloud"',
      guide: 'endpoint-dlp-cloud-upload-audit-events' },
    { id: 'AV-152', pack: 'purview', severity: 'medium', mitre: 'T1005', tactic: 'Collection', sources: ['Purview UAL'],
      title: 'Endpoint DLP Sensitive Document Printed',
      description: 'FilePrinted logged physical/PDF printing of sensitive-labeled content—relevant for insider-risk and departing-employee triage.',
      fpNote: 'Normal office printing workflows.',
      remediation: 'Correlate spikes with resignation notices or FileDownloaded bursts.',
      kql: 'OfficeActivity | where Operation == "FilePrinted"',
      guide: 'endpoint-dlp-fileprinted-exfil-hunting' },
    { id: 'AV-153', pack: 'purview', severity: 'critical', mitre: 'T1490', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Purview Preservation Lock / Retention Policy Altered',
      description: 'Add/Set-RetentionCompliancePolicy modified retention scope or attempted Preservation Lock changes.',
      fpNote: 'Planned legal retention policy deployment.',
      remediation: 'Verify Preservation Lock remains intact and confirm compliance sign-off.',
      kql: 'OfficeActivity | where Operation in ("Add-RetentionCompliancePolicy","Set-RetentionCompliancePolicy")',
      guide: 'purview-preservation-lock-audit-forensics' },
    { id: 'AV-154', pack: 'purview', severity: 'medium', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'MIP / Sensitivity Label Action Updated',
      description: 'SensitivityLabelApplied, SensitivityLabelUpdated, or AipSensitivityLabelAction altered document classification metadata.',
      fpNote: 'Standard user classification during authoring.',
      remediation: 'Focus on downgrades from Confidential/Highly Confidential to Public/General.',
      kql: 'OfficeActivity | where Operation in ("SensitivityLabelApplied","SensitivityLabelUpdated","AipSensitivityLabelAction")',
      guide: 'purview-sensitivity-label-updated-forensics' },

    // === POWER PLATFORM, AI & COPILOT EXPANSION (6: AV-155..AV-160) ===
    { id: 'AV-155', pack: 'power', severity: 'high', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Power Platform DLP Policy Tampered',
      description: 'CreateDlpPolicy, UpdateDlpPolicy, or DeleteDlpPolicy altered connector blocking rules (allowing HTTP/SMTP/cloud exfil flows).',
      fpNote: 'Authorized Power Platform Center of Excellence (CoE) change.',
      remediation: 'Check connector classifications (Business vs Non-Business vs Blocked) for relaxed HTTP/external connectors.',
      kql: 'OfficeActivity | where Operation in ("CreateDlpPolicy","UpdateDlpPolicy","DeleteDlpPolicy")',
      guide: 'power-platform-dlp-policy-tampering' },
    { id: 'AV-156', pack: 'power', severity: 'medium', mitre: 'T1566', tactic: 'Initial Access', sources: ['Purview UAL'],
      title: 'Power Apps Created or Published (Shadow App Risk)',
      description: 'CreateApp or PublishApp deployed a custom Power App capable of impersonating internal IT/HR portals or reading connectors.',
      fpNote: 'Approved citizen-developer business apps.',
      remediation: 'Verify app sharing scope, embedded connectors, and maker identity.',
      kql: 'OfficeActivity | where Operation in ("CreateApp","PublishApp")',
      guide: 'power-apps-createapp-publishapp-audit' },
    { id: 'AV-157', pack: 'power', severity: 'high', mitre: 'T1213', tactic: 'Collection', sources: ['Purview UAL'],
      title: 'Copilot Studio / AI Bot Interaction & Publishing',
      description: 'BotPublish, AiAppInteraction, or Copilot Studio agent activity referencing enterprise data sources or external webhooks.',
      fpNote: 'Approved enterprise Copilot Studio rollout.',
      remediation: 'Inspect AccessedResources, AppHost, and unauthenticated public agent channels.',
      kql: 'OfficeActivity | where Operation in ("BotPublish","AiAppInteraction")',
      guide: 'copilot-studio-bot-data-exfil-logs' },
    { id: 'AV-158', pack: 'power', severity: 'high', mitre: 'T1098', tactic: 'Privilege Escalation', sources: ['Purview UAL'],
      title: 'Power BI Workspace Access Escalation / Takeover',
      description: 'AddWorkspaceUser, UpdateWorkspaceAccess, or TakeOverDataset elevated BI workspace or semantic-model ownership.',
      fpNote: 'Scheduled Power BI admin rotation.',
      remediation: 'Audit newly added Admins/Members and external guest permissions on sensitive datasets.',
      kql: 'OfficeActivity | where Operation in ("AddWorkspaceUser","UpdateWorkspaceAccess","TakeOverDataset")',
      guide: 'power-bi-workspace-access-escalation' },
    { id: 'AV-159', pack: 'power', severity: 'medium', mitre: 'T1566.002', tactic: 'Initial Access', sources: ['Purview UAL'],
      title: 'Microsoft Sway Phishing Lure Creation / Share',
      description: 'CreateSway or ShareSway observed—Microsoft Sway pages are frequently abused to host trusted-domain credential phishing lures.',
      fpNote: 'Marketing/comms newsletters created internally.',
      remediation: 'Inspect Sway URL, external share flags, and linked sign-in redirects.',
      kql: 'OfficeActivity | where Operation in ("CreateSway","ShareSway")',
      guide: 'microsoft-sway-phishing-audit-logs' },
    { id: 'AV-160', pack: 'power', severity: 'high', mitre: 'T1530', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'Dataverse Bulk Export or Environment Deletion',
      description: 'ExportToExcel, RetrieveMultiple burst, or DeleteEnvironment executed in Microsoft Dataverse / Power Platform.',
      fpNote: 'Authorized CRM reporting exports.',
      remediation: 'Review record counts, user role, and source IP for anomalous bulk extraction.',
      kql: 'OfficeActivity | where Operation in ("ExportToExcel","DeleteEnvironment","RetrieveMultiple")',
      guide: 'microsoft-dataverse-audit-log-forensics' },

    // === DEFENDER XDR EXPANSION (6: AV-161..AV-166) ===
    { id: 'AV-161', pack: 'xdr', severity: 'critical', mitre: 'T1078', tactic: 'Initial Access', sources: ['Defender XDR'],
      title: 'Defender XDR High/Critical Alert Evidence Ingested',
      description: 'AlertInfo / AlertEvidence record carrying High or Critical severity detected in the exported XDR telemetry.',
      fpNote: 'Closed/benign-positive alerts verified by SOC (check AlertStatus/Classification).',
      remediation: 'Pivot on AlertId, AccountUpn, DeviceName, and RemoteIP across all schemas.',
      kql: 'AlertInfo | where Severity in ("High","Critical") | join kind=inner AlertEvidence on AlertId',
      guide: 'defender-alertinfo-alertevidence-kql' },
    { id: 'AV-162', pack: 'xdr', severity: 'critical', mitre: 'T1059.001', tactic: 'Execution', sources: ['Defender XDR'],
      title: 'XDR Suspicious LOLBin / Encoded PowerShell / Rclone',
      description: 'DeviceProcessEvents captured encoded PowerShell, download-cradle flags, mshta/rundll32 HTTP, certutil URLCache, or rclone.exe.',
      fpNote: 'Authorized IT automation scripts or security testing.',
      remediation: 'Isolate endpoint if unrecognized and dump initiating process tree and network destinations.',
      kql: 'DeviceProcessEvents | where ProcessCommandLine has_any ("-enc","-encodedcommand","frombase64string","downloadstring","-urlcache","rclone")',
      guide: 'defender-xdr-custom-detection-guide' },
    { id: 'AV-163', pack: 'xdr', severity: 'high', mitre: 'T1087.002', tactic: 'Discovery', sources: ['Defender XDR'],
      title: 'XDR IdentityQueryEvents Active Directory / LDAP Recon',
      description: 'IdentityQueryEvents recorded LDAP/SAMR/DNS directory queries enumerating privileged groups, users, or SPNs.',
      fpNote: 'Authorized directory scanners or IAM management consoles.',
      remediation: 'Group by DeviceName and AccountName; investigate BloodHound/Sharphound-like bursts.',
      kql: 'IdentityQueryEvents | where ActionType == "LDAP query" and Query has_any ("adminCount","Domain Admins","servicePrincipalName")',
      guide: 'defender-identityqueryevents-recon-kql' },
    { id: 'AV-164', pack: 'xdr', severity: 'high', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Purview UAL', 'Defender XDR'],
      title: 'Tenant Allow/Block List (TABL) Modified',
      description: 'New/Set/Remove-TenantAllowBlockListItems altered Defender sender, URL, file hash, or IP allow/block overrides.',
      fpNote: 'Approved false-positive sender override with documented expiration.',
      remediation: 'Audit newly allowed domains/URLs/hashes to ensure attacker infrastructure was not whitelisted.',
      kql: 'OfficeActivity | where Operation in ("New-TenantAllowBlockListItems","Set-TenantAllowBlockListItems","Remove-TenantAllowBlockListItems")',
      guide: 'defender-tabl-allow-block-list-auditing' },
    { id: 'AV-165', pack: 'xdr', severity: 'high', mitre: 'T1528', tactic: 'Credential Access', sources: ['Entra Sign-In', 'Defender XDR'],
      title: 'Service Principal Sign-In Anomaly (Workload Identity)',
      description: 'AADServicePrincipalSignInLogs event showing failure, risky sign-in, or unfamiliar IP authenticating as an app/service principal.',
      fpNote: 'CI/CD runner IP migration or scheduled secret rotation.',
      remediation: 'Verify ServicePrincipalId/AppId against approved cloud egress CIDRs and inspect app credentials.',
      kql: 'AADServicePrincipalSignInLogs | where ResultType != "0" or IPAddress !in ("<approved_egress>")',
      guide: 'sentinel-aadserviceprincipal-signin-kql' },
    { id: 'AV-166', pack: 'xdr', severity: 'high', mitre: 'T1550.004', tactic: 'Lateral Movement', sources: ['Entra Sign-In', 'Defender XDR'],
      title: 'Non-Interactive Token Multi-IP Reuse (Cookie Replay)',
      description: 'AADNonInteractiveUserSignInLogs recorded non-interactive token reuse for one actor across 2+ distinct public IPs.',
      fpNote: 'Corporate VPN failover or dual-stack mobile roaming.',
      remediation: 'Compare IP ASNs and UserAgents; revoke refresh tokens immediately if one IP belongs to a VPS/proxy.',
      kql: 'AADNonInteractiveUserSignInLogs | summarize IPs=dcount(IPAddress) by UserPrincipalName, AppDisplayName | where IPs >= 2',
      guide: 'sentinel-aadnoninteractive-signin-kql' },

    // === GRAPH API & INTUNE EXPANSION (4: AV-167..AV-170) ===
    { id: 'AV-167', pack: 'graph', severity: 'high', mitre: 'T1072', tactic: 'Execution', sources: ['Graph / Intune'],
      title: 'Intune Win32 / MobileApp Deployment Modified',
      description: 'Intune created, patched, or assigned a Win32LobApp or MobileApp package—enables enterprise-wide endpoint payload rollout.',
      fpNote: 'Scheduled endpoint software packaging updates.',
      remediation: 'Validate installer hash/signature, author identity, and assigned device groups.',
      kql: 'IntuneAuditLogs | where OperationName has_any ("Win32LobApp","MobileApp")',
      guide: 'intune-win32-app-deployment-forensics' },
    { id: 'AV-168', pack: 'graph', severity: 'critical', mitre: 'T1098.005', tactic: 'Persistence', sources: ['Graph / Intune'],
      title: 'Intune DEM / MDM Enrollment Token Modified',
      description: 'DeviceEnrollmentConfiguration or EnrollmentProgramToken changed—attackers enroll rogue devices to satisfy compliant-device CA policies.',
      fpNote: 'Annual ABM/ADE token renewal by Endpoint Engineering.',
      remediation: 'Audit newly enrolled devices and verify enrollment restriction baselines.',
      kql: 'IntuneAuditLogs | where OperationName has_any ("DeviceEnrollmentConfiguration","EnrollmentProgramToken")',
      guide: 'intune-dem-enrollment-token-abuse-hunt' },
    { id: 'AV-169', pack: 'graph', severity: 'medium', mitre: 'T1087.004', tactic: 'Discovery', sources: ['Graph / Intune'],
      title: 'Graph API Security / AuditLogs Reconnaissance',
      description: 'MicrosoftGraphActivityLogs GET query targeting /auditLogs, /security/alerts, /security/incidents, or /identityProtection/.',
      fpNote: 'Authorized SIEM/SOAR collectors (filter by AppId).',
      remediation: 'Verify calling AppId and IP; attackers probe security logs to evade SOC visibility.',
      kql: 'MicrosoftGraphActivityLogs | where RequestMethod == "GET" and RequestUri has_any ("/auditLogs","/security/alerts","/identityProtection/")',
      guide: 'graph-security-hunting-api-automation' },
    { id: 'AV-170', pack: 'graph', severity: 'high', mitre: 'T1087.004', tactic: 'Discovery', sources: ['Graph / Intune'],
      title: 'Graph API Directory Enumeration Burst (/users, /groups)',
      description: 'MicrosoftGraphActivityLogs recorded 3+ GET requests against /users, /groups, /directoryObjects, or /devices—classic AADInternals/ROADtools recon.',
      fpNote: 'Approved HR/SCIM sync or asset inventory connectors.',
      remediation: 'Correlate AppId/UserAgent against known automation and revoke unrecognized tokens.',
      kql: 'MicrosoftGraphActivityLogs | where RequestMethod == "GET" and RequestUri has_any ("/users","/groups","/directoryObjects") | summarize C=count() by AppId, IpAddress | where C >= 3',
      guide: 'microsoft-graph-powershell-and-app-only-token-abuse-detection' },

    // === IDENTITY GOVERNANCE, PROTECTION & MULTI-STAGE ATTACK CHAINS (10: AV-171..AV-180) ===
    { id: 'AV-171', pack: 'identity_gov', severity: 'critical', mitre: 'T1562', tactic: 'Defense Evasion', sources: ['Entra Audit'],
      title: 'Identity Protection Risk Dismissed or Confirmed',
      description: 'Confirm user compromised, Dismiss user risk, or Dismiss sign-in risk modified Entra ID Protection state.',
      fpNote: 'Verified SOC analyst closing investigated alerts.',
      remediation: 'Verify risk dismissal was not executed by a compromised Security/Global Admin account.',
      kql: 'AuditLogs | where OperationName has_any ("Confirm user compromised","Dismiss user risk","Dismiss sign-in risk")',
      guide: 'sentinel-aadriskyusers-userriskevents-kql' },
    { id: 'AV-172', pack: 'identity_gov', severity: 'high', mitre: 'T1098.003', tactic: 'Privilege Escalation', sources: ['Entra Audit'],
      title: 'PIM Activation or Permanent Role Assignment',
      description: 'PIM roleAssignmentScheduleRequests activation or permanent assignment outside PIM detected—verify business justification.',
      fpNote: 'Approved on-call privileged access window.',
      remediation: 'Confirm ITSM ticket, activation duration, and whether role bypasses PIM approval.',
      kql: 'AuditLogs | where OperationName has_any ("Add member to role outside of PIM","roleAssignmentScheduleRequests","completed (PIM activation)")',
      guide: 'pim-privileged-identity-management-activation-forensics-and-anomalies' },
    { id: 'AV-173', pack: 'identity_gov', severity: 'critical', mitre: 'T1078.004', tactic: 'Initial Access', sources: ['Entra Sign-In', 'Entra Audit', 'Purview UAL'],
      title: 'Break-Glass / Emergency Account Activity',
      description: 'Sign-in or directory action executed by an account matching emergency/break-glass naming (breakglass, break-glass, emergency-admin, bg-admin).',
      fpNote: 'Scheduled quarterly break-glass DR testing.',
      remediation: 'Page Security Lead immediately; confirm DR test window or initiate full tenant containment.',
      kql: 'SigninLogs | where UserPrincipalName has_any ("breakglass","break-glass","emergency-admin","bg-admin")',
      guide: 'break-glass-emergency-account-monitoring-in-entra-sign-in-logs' },
    { id: 'AV-174', pack: 'identity_gov', severity: 'high', mitre: 'T1098.003', tactic: 'Privilege Escalation', sources: ['Entra Audit'],
      title: 'Administrative Unit Scope / Membership Modified',
      description: 'Add/Remove member or scoped role assignment on an Entra Administrative Unit—potential scope-boundary escalation.',
      fpNote: 'Authorized regional IT delegation changes.',
      remediation: 'Review modified AU membership and scoped Role Admin rights.',
      kql: 'AuditLogs | where OperationName has_any ("administrative unit","scoped role")',
      guide: 'administrative-unit-scope-bypass-forensics' },
    { id: 'AV-175', pack: 'identity_gov', severity: 'critical', mitre: 'T1114.003', tactic: 'Collection', sources: ['Purview UAL', 'Entra Sign-In'],
      title: 'Attack Chain: Initial Risk / Legacy Auth → BEC Persistence',
      description: 'Cross-event correlation: same actor hit Initial Access/Risk/AiTM/Legacy Auth (AV-002/003/006/044/093) AND Exchange stealth/forwarding/recon (AV-001/007/008/016/024/027).',
      fpNote: 'Low FP rate; verify correlated events fall inside a legitimate troubleshooting window.',
      remediation: 'Declare potential BEC incident: revoke refresh tokens, reset password, remove stealth rules, scope MailItemsAccessed.',
      kql: 'SigninLogs | where RiskLevelDuringSignIn in ("high","medium") | join kind=inner (OfficeActivity | where Operation in ("New-InboxRule","Set-InboxRule","Set-Mailbox","New-TransportRule")) on $left.UserPrincipalName == $right.UserId',
      guide: 'kql-multi-stage-bec-chain-detection' },
    { id: 'AV-176', pack: 'identity_gov', severity: 'critical', mitre: 'T1556.006', tactic: 'Persistence', sources: ['Entra Sign-In', 'Entra Audit'],
      title: 'Attack Chain: AiTM / Risk Sign-In → MFA or OAuth Persistence',
      description: 'Cross-event correlation: same actor hit AiTM/Session Flip/Risk/Scripted UA (AV-003/006/031/044) AND MFA/OAuth/TAP persistence (AV-004/005/061/132/133).',
      fpNote: 'Very low FP rate; investigate immediately.',
      remediation: 'Revoke all sessions, remove rogue MFA factors and OAuth grants, rotate credentials, and hunt Graph/Exchange activity.',
      kql: 'SigninLogs | where RiskLevelDuringSignIn == "high" | join kind=inner (AuditLogs | where OperationName has_any ("security info","Consent to application")) on $left.UserPrincipalName == $right.InitiatedBy',
      guide: 'mitre-t1556-006-mfa-hijack-entra-logs' },
    { id: 'AV-177', pack: 'identity_gov', severity: 'critical', mitre: 'T1530', tactic: 'Exfiltration', sources: ['Purview UAL', 'Graph / Intune'],
      title: 'Attack Chain: Reconnaissance → Data Exfiltration',
      description: 'Cross-event correlation: same actor performed Recon/Search/Access (AV-007/066/101/116/169/170) AND Exfiltration/External Sharing/Forwarding (AV-008/010/070/075/088/102/138/150/151).',
      fpNote: 'Departing employees or bulk project migrations; verify business authorization.',
      remediation: 'Freeze external shares, revoke tokens, preserve UAL/Graph logs, and engage Legal/Privacy if regulated data was accessed.',
      kql: 'OfficeActivity | where Operation in ("SearchQueryInitiatedSharePoint","MailItemsAccessed") | join kind=inner (OfficeActivity | where Operation in ("FileDownloaded","AnonymousLinkCreated","FileUploadedToCloud")) on UserId',
      guide: 'mitre-t1530-cloud-storage-exfil-m365' },
    { id: 'AV-178', pack: 'identity_gov', severity: 'critical', mitre: 'T1562.008', tactic: 'Defense Evasion', sources: ['Purview UAL', 'Entra Audit', 'Graph / Intune'],
      title: 'Attack Chain: Privilege Escalation → Defense Evasion',
      description: 'Cross-event correlation: same actor hit Privilege Escalation (AV-011/030/050/061/131/172) AND Security Control/Audit Tampering (AV-012/015/019/021/029/052/053/080/081/082/147/164).',
      fpNote: 'Rare outside major planned security migrations.',
      remediation: 'Treat as critical tenant compromise; use break-glass account to revert CA/audit/DLP tampering and isolate initiator.',
      kql: 'AuditLogs | where OperationName has "Add member to role" | join kind=inner (AuditLogs | where OperationName has_any ("conditional access","named location")) on InitiatedBy',
      guide: 'mitre-t1562-008-disable-cloud-logs-m365' },
    { id: 'AV-179', pack: 'identity_gov', severity: 'high', mitre: 'T1550.001', tactic: 'Lateral Movement', sources: ['Entra Sign-In', 'Entra Audit'],
      title: 'Attack Chain: Post-Reset / Revocation Token Replay (50173/50133)',
      description: 'Same actor emitted AADSTS50173 or AADSTS50133 (revoked token) in a timeline containing a password reset or StsRefreshTokenValidFrom revocation.',
      fpNote: 'Benign cached mobile clients retrying post-reset (check ASN/IP against attacker IP).',
      remediation: 'Confirm attacker IP stops obtaining new ResultType=0 tokens after revocation.',
      kql: 'SigninLogs | where ResultType in ("50173","50133") | project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName',
      guide: 'aadsts50173-revoked-token-post-password-reset' },
    { id: 'AV-180', pack: 'identity_gov', severity: 'high', mitre: 'T1098', tactic: 'Persistence', sources: ['Entra Audit', 'Defender XDR'],
      title: 'Hybrid Identity / SCIM Provisioning Anomaly',
      description: 'AADProvisioningLogs or hybrid sync/PTA agent event detected (e.g., anomalous provisioning failure/write or AD Connect agent change).',
      fpNote: 'Planned SCIM/Entra Connect maintenance.',
      remediation: 'Confirm provisioning target app and agent server identity with Hybrid Identity team.',
      kql: 'AADProvisioningLogs | where ResultType != "Success" or Action in ("Create","Update","Delete")',
      guide: 'sentinel-aadprovisioninglogs-scim-kql' },

    // === v3.0 AI, AGENTS, PASSKEYS & PRT PERSISTENCE (10: AV-181..AV-190) ===
    { id: 'AV-181', pack: 'ai_agents', severity: 'high', mitre: 'T1556.006', tactic: 'Persistence', sources: ['Entra Audit', 'Purview UAL'],
      title: 'Passkey / FIDO2 Credential Registered',
      description: 'User or admin registered a FIDO2 security key or synced Passkey authentication method—high-value persistence if performed after risky sign-in.',
      fpNote: 'Planned rollout of phishing-resistant MFA keys or IT onboarding.',
      remediation: 'Verify registration IP, AAGUID, and device compliance against corporate provisioning records.',
      kql: 'AuditLogs | where OperationName has_any ("passkey","FIDO2") and OperationName has_any ("register","add") | project TimeGenerated, InitiatedBy, TargetResources',
      guide: 'fido2-passkey-registration-anomaly-hunting' },
    { id: 'AV-182', pack: 'ai_agents', severity: 'high', mitre: 'T1098.005', tactic: 'Persistence', sources: ['Entra Audit', 'Entra Sign-In'],
      title: 'Temporary Access Pass (TAP) Issued or Redeemed',
      description: 'A Temporary Access Pass was created, modified, or redeemed to bypass MFA during onboarding or account recovery.',
      fpNote: 'Authorized helpdesk account recovery with ticket verification.',
      remediation: 'Confirm issuing admin, ticket ID, and subsequent security info registrations; revoke unused TAPs immediately.',
      kql: 'AuditLogs | where OperationName has "Temporary Access Pass" or tostring(TargetResources) has "temporaryAccessPass" | project TimeGenerated, OperationName, InitiatedBy',
      guide: 'temporary-access-pass-tap-abuse-forensics' },
    { id: 'AV-183', pack: 'ai_agents', severity: 'critical', mitre: 'T1556.006', tactic: 'Defense Evasion', sources: ['Entra Audit', 'Purview UAL'],
      title: 'Passkey / FIDO2 or MFA Method Deleted',
      description: 'Existing strong authentication method (Passkey, FIDO2, Authenticator) was deleted or disabled, potentially locking out legitimate owners or downgrading MFA.',
      fpNote: 'User replacing a lost or upgraded hardware key via verified ticket.',
      remediation: 'Audit actor IP and immediately restore legitimate user methods if unauthorized; revoke active refresh tokens.',
      kql: 'AuditLogs | where OperationName has_any ("deleted security info","delete passkey","delete fido2","removed authenticator") | project TimeGenerated, OperationName, InitiatedBy, TargetResources',
      guide: 'auditvane-rule-av-004-rogue-mfa-forensics' },
    { id: 'AV-184', pack: 'ai_agents', severity: 'high', mitre: 'T1530', tactic: 'Collection', sources: ['Purview UAL'],
      title: 'External AI App / Plugin Interaction (AIAppInteraction)',
      description: 'Non-Microsoft AI application or extension interacted with enterprise M365 data under Purview AIAppInteraction logging.',
      fpNote: 'Approved enterprise AI copilots and connectors.',
      remediation: 'Review AppIdentity, data scope, and DLP policy enforcement for the connected AI app.',
      kql: 'OfficeActivity | where RecordType == 261 or Operation == "AIAppInteraction" | project TimeGenerated, UserId, ClientIP, Operation, AuditData',
      guide: 'copilotinteraction-purview-audit-logs' },
    { id: 'AV-185', pack: 'ai_agents', severity: 'critical', mitre: 'T1059', tactic: 'Execution', sources: ['Purview UAL'],
      title: 'AI Agent Tool Execution (AIExecuteTool)',
      description: 'Agent 365 or Copilot Studio agent invoked an external tool, connector, or API action (AIExecuteTool).',
      fpNote: 'Scheduled business workflow agents operating within approved permissions.',
      remediation: 'Inspect tool arguments, outbound endpoints, and agent identity permissions for prompt-injection abuse.',
      kql: 'OfficeActivity | where Operation == "AIExecuteTool" | project TimeGenerated, UserId, ClientIP, AuditData',
      guide: 'copilot-studio-bot-data-exfil-logs' },
    { id: 'AV-186', pack: 'ai_agents', severity: 'high', mitre: 'T1059', tactic: 'Execution', sources: ['Purview UAL'],
      title: 'Autonomous AI Agent Invocation (AIInvokeAgent)',
      description: 'Enterprise AI agent was invoked (AIInvokeAgent) across M365 data or cross-tenant connectors.',
      fpNote: 'Authorized Copilot Studio / Agent 365 user queries.',
      remediation: 'Correlate invoking actor, source IP, and downstream data access or external sharing events.',
      kql: 'OfficeActivity | where Operation == "AIInvokeAgent" | project TimeGenerated, UserId, ClientIP, AuditData',
      guide: 'copilot-studio-bot-data-exfil-logs' },
    { id: 'AV-187', pack: 'ai_agents', severity: 'medium', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'AI Guardrail Triggered or Altered (AIGuardrail)',
      description: 'AI safety guardrail triggered on prompt/response content or was modified by an operator.',
      fpNote: 'Benign user prompts triggering overly strict content filters.',
      remediation: 'Inspect guardrail event metadata to distinguish prompt-injection probes from policy tuning.',
      kql: 'OfficeActivity | where Operation == "AIGuardrail" | project TimeGenerated, UserId, ClientIP, AuditData',
      guide: 'copilotinteraction-purview-audit-logs' },
    { id: 'AV-188', pack: 'ai_agents', severity: 'high', mitre: 'T1098', tactic: 'Persistence', sources: ['Purview UAL'],
      title: 'AI Agent / Copilot Studio Agent Created or Published',
      description: 'A new autonomous agent or Copilot Studio bot was created, updated, or published to tenant users.',
      fpNote: 'Reviewed citizen-developer or IT automation deployments.',
      remediation: 'Audit data sources, connectors, authentication mode, and anonymous/external sharing toggles on the agent.',
      kql: 'OfficeActivity | where Operation in ("CreateAgent","UpdateAgent","PublishAgent","CopilotStudioAgentCreated") | project TimeGenerated, UserId, ClientIP, Operation',
      guide: 'copilot-studio-bot-data-exfil-logs' },
    { id: 'AV-189', pack: 'ai_agents', severity: 'high', mitre: 'T1530', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'Copilot Accessed High-Value / Sensitive Resources',
      description: 'CopilotInteraction event contains AccessedResources referencing high-value keywords (wire, invoice, payroll, password, M&A, board, confidential, secret).',
      fpNote: 'Legitimate finance, legal, or HR staff summarizing authorized files.',
      remediation: 'Verify sensitivity labels and verify whether the session matches a compromised IP or User-Agent.',
      kql: 'OfficeActivity | where Operation == "CopilotInteraction" and tostring(AuditData) matches "(?i)(wire|invoice|payroll|password|board|confidential|secret)"',
      guide: 'copilotinteraction-purview-audit-logs' },
    { id: 'AV-190', pack: 'ai_agents', severity: 'critical', mitre: 'T1550.001', tactic: 'Persistence', sources: ['Entra Audit', 'Entra Sign-In'],
      title: 'Rogue Entra Device Registration (PRT / ROADtools Pattern)',
      description: 'Register device / Add registered device event or ROADtools/roadtx indicator detected—attackers register rogue devices to mint Primary Refresh Tokens (PRTs) that survive password resets.',
      fpNote: 'Legitimate Windows Autopilot, Intune, or BYOD device enrollments.',
      remediation: 'Disable rogue device objects in Entra ID, revoke refresh tokens, and restrict device join/register settings.',
      kql: 'AuditLogs | where OperationName in ("Register device","Add registered device") or tostring(InitiatedBy) has_any ("roadtools","roadtx") | project TimeGenerated, OperationName, InitiatedBy, TargetResources',
      guide: 'add-device-entra-join-persistence-forensics' },

    // === v3.0 EXCHANGE EXPANSION (4: AV-191..AV-194) ===
    { id: 'AV-191', pack: 'exchange', severity: 'high', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'External Email Warning Banner Changed (Set-ExternalInOutlook)',
      description: 'Native Outlook [External] sender tagging configuration modified or disabled tenant-wide.',
      fpNote: 'Scheduled Exchange branding updates adding allowlisted partner domains.',
      remediation: 'Confirm Set-ExternalInOutlook -Enabled $true and audit AllowList additions for lookalike domains.',
      kql: 'OfficeActivity | where Operation == "Set-ExternalInOutlook" | project TimeGenerated, UserId, ClientIP, Parameters',
      guide: 'set-transportrule-modification-audit-logs' },
    { id: 'AV-192', pack: 'exchange', severity: 'high', mitre: 'T1114.003', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'Tenant Transport Configuration Modified (Set-TransportConfig)',
      description: 'Organization-wide mail routing, journaling, or message-delivery limit altered via Set-TransportConfig.',
      fpNote: 'Approved Exchange engineering changes.',
      remediation: 'Compare Parameters against baseline Get-TransportConfig output to rule out stealth mail routing.',
      kql: 'OfficeActivity | where Operation == "Set-TransportConfig" | project TimeGenerated, UserId, ClientIP, Parameters',
      guide: 'investigating-external-email-forwarding-set-mailbox-and-transport-rules' },
    { id: 'AV-193', pack: 'exchange', severity: 'medium', mitre: 'T1098', tactic: 'Persistence', sources: ['Purview UAL'],
      title: 'Mailbox Folder Delegate Modified (Set-MailboxFolderPermission)',
      description: 'Existing delegate permissions on an Inbox, Calendar, or Mail folder were modified.',
      fpNote: 'Executive assistant delegation updates approved by HR/IT.',
      remediation: 'Review target folder, AccessRights (Owner/Editor/Reviewer), and grantee account legitimacy.',
      kql: 'OfficeActivity | where Operation == "Set-MailboxFolderPermission" | project TimeGenerated, UserId, ClientIP, Parameters',
      guide: 'add-mailboxfolderpermission-audit-log-hunting' },
    { id: 'AV-194', pack: 'exchange', severity: 'high', mitre: 'T1564.008', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Permanent Email Destruction (HardDelete)',
      description: 'One or more mailbox items were permanently hard-deleted, bypassing Deleted Items recovery—common BEC evidence cleanup.',
      fpNote: 'Automated retention scripts or power users pressing Shift+Delete.',
      remediation: 'Check Recoverable Items / Purges folder and correlate with inbox-rule or suspicious IP sign-ins.',
      kql: 'OfficeActivity | where Operation == "HardDelete" | project TimeGenerated, UserId, ClientIP, Folder, AffectedItems',
      guide: 'investigating-softdelete-and-harddelete-mailbox-tampering-events' },

    // === v3.0 ENTRA ID & AADSTS EXPANSION (6: AV-195..AV-200) ===
    { id: 'AV-195', pack: 'entra', severity: 'high', mitre: 'T1078.004', tactic: 'Defense Evasion', sources: ['Entra Sign-In'],
      title: 'Unsupported Device Platform Blocked (AADSTS50005)',
      description: 'Sign-in attempt originated from a device OS or platform denied by Conditional Access policy (AADSTS50005).',
      fpNote: 'Legitimate employee trying Linux/unsupported OS on corporate portal.',
      remediation: 'Confirm User-Agent and IP against user normal endpoints to spot spoofed attacker platforms.',
      kql: 'SigninLogs | where ResultType == "50005" | project TimeGenerated, UserPrincipalName, IPAddress, UserAgent, DeviceDetail',
      guide: 'aadsts53000-compliant-device-required-ca-logs' },
    { id: 'AV-196', pack: 'entra', severity: 'medium', mitre: 'T1550.001', tactic: 'Credential Access', sources: ['Entra Sign-In'],
      title: 'Invalid Token or SAML Assertion (AADSTS50013)',
      description: 'Entra ID rejected a malformed, expired, or mismatched SAML/JWT assertion (AADSTS50013)—potential token-replay or Golden SAML testing.',
      fpNote: 'Clock skew on federated IdP or misconfigured SAML service provider.',
      remediation: 'Check AD FS / IdP signing cert integrity and compare source IP against known federated servers.',
      kql: 'SigninLogs | where ResultType == "50013" | project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, Status',
      guide: 'federated-identity-and-saml-golden-ticket-indicators-in-entra-logs' },
    { id: 'AV-197', pack: 'entra', severity: 'high', mitre: 'T1550.001', tactic: 'Defense Evasion', sources: ['Entra Sign-In'],
      title: 'PKCE Code Verifier Mismatch (AADSTS50148)',
      description: 'OAuth code_verifier failed to match code_challenge (AADSTS50148)—indicator of auth-code interception or relay attempt.',
      fpNote: 'Buggy OAuth client implementation losing state across redirects.',
      remediation: 'Investigate client AppId, redirect URI, and source IP for authorization-code phishing.',
      kql: 'SigninLogs | where ResultType == "50148" | project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName',
      guide: 'aadsts50133-session-revoked-token-forensics' },
    { id: 'AV-198', pack: 'entra', severity: 'medium', mitre: 'T1078.004', tactic: 'Initial Access', sources: ['Entra Sign-In'],
      title: 'Unauthorized API Resource Request (AADSTS650057)',
      description: 'Application requested access to a resource or scope not granted in its registration (AADSTS650057).',
      fpNote: 'App registration updated without refreshing consent permissions.',
      remediation: 'Review requested scopes and verify no unauthorized OAuth client is probing Graph/Exchange APIs.',
      kql: 'SigninLogs | where ResultType == "650057" | project TimeGenerated, UserPrincipalName, IPAddress, AppDisplayName, ResourceDisplayName',
      guide: 'aadsts65001-oauth-consent-missing-entra-logs' },
    { id: 'AV-199', pack: 'entra', severity: 'high', mitre: 'T1098.001', tactic: 'Persistence', sources: ['Entra Sign-In'],
      title: 'Disabled Service Principal Sign-In Attempt (AADSTS7000112)',
      description: 'Authentication attempted against a disabled enterprise app service principal (AADSTS7000112).',
      fpNote: 'Decommissioned integration script still holding old credentials.',
      remediation: 'Trace source IP and rotate/delete stale credentials on the disabled app object.',
      kql: 'AADServicePrincipalSignInLogs | where ResultType == "7000112" | project TimeGenerated, ServicePrincipalName, IPAddress',
      guide: 'aadsts500011-resource-principal-not-found' },
    { id: 'AV-200', pack: 'entra', severity: 'high', mitre: 'T1550.001', tactic: 'Defense Evasion', sources: ['Entra Sign-In'],
      title: 'Invalid SSO Session Post-Password Change (AADSTS50132)',
      description: 'Stale or stolen session cookie/PRT presented after a password change or expiration (AADSTS50132).',
      fpNote: 'Cached desktop/mobile sessions refreshing immediately after user reset.',
      remediation: 'Inspect IP/ASN and User-Agent; if foreign, verify password reset also revoked PRTs and OAuth grants.',
      kql: 'SigninLogs | where ResultType == "50132" | project TimeGenerated, UserPrincipalName, IPAddress, UserAgent, AppDisplayName',
      guide: 'aadsts50173-revoked-token-post-password-reset' },

    // === v3.0 OAUTH & PERSISTENCE EXPANSION (4: AV-201..AV-204) ===
    { id: 'AV-201', pack: 'oauth', severity: 'critical', mitre: 'T1098.001', tactic: 'Persistence', sources: ['Entra Audit'],
      title: 'Service Principal Secret or Certificate Added',
      description: 'Credentials (client secret or X.509 cert) added directly to a Service Principal—silent persistence surviving user password resets.',
      fpNote: 'Planned certificate rollover by DevOps/Identity automation.',
      remediation: 'Confirm app owner, key validity window, and remove unapproved secrets/certificates immediately.',
      kql: 'AuditLogs | where OperationName has "Add service principal credentials" | project TimeGenerated, InitiatedBy, TargetResources',
      guide: 'remove-service-principal-credentials-audit' },
    { id: 'AV-202', pack: 'oauth', severity: 'high', mitre: 'T1098.003', tactic: 'Privilege Escalation', sources: ['Entra Audit'],
      title: 'Tenant Consent Policy Weakened',
      description: 'OAuth user-consent or admin-consent workflow settings modified, potentially permitting broad illicit app grants.',
      fpNote: 'Documented governance change reviewed by IAM leadership.',
      remediation: 'Verify EnableAdminConsentRequests and PermissionGrantPoliciesAssigned remain tightly scoped.',
      kql: 'AuditLogs | where OperationName has_any ("consent policy","Update consent") | project TimeGenerated, OperationName, InitiatedBy, TargetResources',
      guide: 'consent-to-application-vs-add-oauth2permissiongrant-log-analysis' },
    { id: 'AV-203', pack: 'oauth', severity: 'critical', mitre: 'T1556.001', tactic: 'Persistence', sources: ['Entra Audit', 'Purview UAL'],
      title: 'Federated Domain Trust Changed (Golden SAML Risk)',
      description: 'Domain authentication mode or federated trust configuration modified (Update domain / Set-MsolDomainAuthentication).',
      fpNote: 'Planned migration between managed and federated IdP authentication.',
      remediation: 'Audit SigningCertificate changes and verify authorized Global Admin change ticket.',
      kql: 'AuditLogs | where OperationName in ("Update domain","Set domain authentication","Set-MsolDomainAuthentication") | project TimeGenerated, OperationName, InitiatedBy, TargetResources',
      guide: 'federated-identity-and-saml-golden-ticket-indicators-in-entra-logs' },
    { id: 'AV-204', pack: 'oauth', severity: 'high', mitre: 'T1098', tactic: 'Persistence', sources: ['Entra Audit'],
      title: 'Entra Device Removed or Disabled (Delete device)',
      description: 'Registered or joined device object deleted or disabled in Entra ID—possible tampering or incident-cleanup activity.',
      fpNote: 'Automated Intune/Entra stale device hygiene job.',
      remediation: 'Confirm device object deletion was initiated by approved lifecycle automation.',
      kql: 'AuditLogs | where OperationName in ("Delete device","Disable device") | project TimeGenerated, OperationName, InitiatedBy, TargetResources',
      guide: 'add-device-entra-join-persistence-forensics' },

    // === v3.0 SHAREPOINT & TEAMS EXPANSION (3: AV-205..AV-207) ===
    { id: 'AV-205', pack: 'collab', severity: 'high', mitre: 'T1567', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'External Sharing Link Modified (SharingLinkUpdated)',
      description: 'Existing SharePoint or OneDrive sharing link scope, expiration, or access level was widened.',
      fpNote: 'Business collaboration team extending a partner project link.',
      remediation: 'Verify TargetUserOrGroupType and expiration settings on the updated link.',
      kql: 'OfficeActivity | where Operation == "SharingLinkUpdated" | project TimeGenerated, UserId, ClientIP, ObjectId',
      guide: 'anonymous-link-created-and-external-sharing-audit-log-investigation' },
    { id: 'AV-206', pack: 'collab', severity: 'high', mitre: 'T1566.002', tactic: 'Initial Access', sources: ['Purview UAL'],
      title: 'File Shared via Microsoft Teams (TeamsFileShared)',
      description: 'File uploaded or shared inside a Teams chat or channel—frequently abused for external vishing/phishing lure delivery.',
      fpNote: 'Normal internal/external project file collaboration.',
      remediation: 'Check whether sender is external/guest and inspect file hash/extension for lure payloads.',
      kql: 'OfficeActivity | where Operation in ("FileSharedInTeams","TeamsFileShared") | project TimeGenerated, UserId, ClientIP, ObjectId',
      guide: 'teams-file-sharing-sharepoint-correlation' },
    { id: 'AV-207', pack: 'collab', severity: 'medium', mitre: 'T1070', tactic: 'Defense Evasion', sources: ['Purview UAL'],
      title: 'Teams Chat Message Deleted (MessageDeleted)',
      description: 'Message deleted from Microsoft Teams chat or channel—potential anti-forensic cleanup after social engineering.',
      fpNote: 'Users correcting typos in routine chats.',
      remediation: 'Preserve deleted messages via Purview Content Search / Substrate compliance copies.',
      kql: 'OfficeActivity | where Operation == "MessageDeleted" and Workload == "MicrosoftTeams" | project TimeGenerated, UserId, ClientIP',
      guide: 'teams-teamdeleted-evidence-destruction-ual' },

    // === v3.0 PURVIEW DLP & EDISCOVERY EXPANSION (3: AV-208..AV-210) ===
    { id: 'AV-208', pack: 'purview', severity: 'high', mitre: 'T1048', tactic: 'Exfiltration', sources: ['Purview UAL'],
      title: 'Endpoint DLP Policy Trigger (DLPEndpoint / RecordType 63)',
      description: 'Purview Endpoint DLP recorded sensitive data handling (clipboard copy, browser upload, or unallowed app access).',
      fpNote: 'Legitimate workflow requiring policy exception approval.',
      remediation: 'Review Sensitivity Label, file hash, destination app, and user override justification.',
      kql: 'OfficeActivity | where RecordType == 63 or Operation == "DlpRuleMatch" | project TimeGenerated, UserId, ClientIP, AuditData',
      guide: 'endpoint-dlp-cloud-upload-audit-events' },
    { id: 'AV-209', pack: 'purview', severity: 'critical', mitre: 'T1530', tactic: 'Collection', sources: ['Purview UAL'],
      title: 'eDiscovery Case Export or Download',
      description: 'Bulk eDiscovery review-set or compliance search export was created or downloaded from Purview.',
      fpNote: 'Authorized Legal/Compliance custodian production.',
      remediation: 'Confirm eDiscovery Manager role, legal matter ID, and destination workstation.',
      kql: 'OfficeActivity | where Operation in ("ExportCreated","SearchExportDownloaded","CaseExportDownloaded") | project TimeGenerated, UserId, ClientIP, Operation',
      guide: 'ediscovery-review-set-export-forensics' },
    { id: 'AV-210', pack: 'purview', severity: 'high', mitre: 'T1485', tactic: 'Impact', sources: ['Purview UAL'],
      title: 'Purview Retention Policy Deleted',
      description: 'Compliance retention policy removed (Remove-RetentionCompliancePolicy), enabling permanent data destruction.',
      fpNote: 'Planned policy consolidation by Compliance Admin.',
      remediation: 'Re-apply preservation locks and confirm who initiated policy deletion.',
      kql: 'OfficeActivity | where Operation == "Remove-RetentionCompliancePolicy" | project TimeGenerated, UserId, ClientIP, Parameters',
      guide: 'purview-retention-policy-deletion-hunting' },

    // === v3.0 DEFENDER XDR EXPANSION (4: AV-211..AV-214) ===
    { id: 'AV-211', pack: 'xdr', severity: 'high', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Defender XDR', 'Purview UAL'],
      title: 'Device Isolation Reversed or Defender Exclusion Added',
      description: 'Containment action reversed (UnisolateDevice) or antivirus exclusion added/changed.',
      fpNote: 'Authorized SOC Analyst releasing a cleared host post-IR.',
      remediation: 'Confirm release ticket ID and audit exclusion paths for temp/appdata/script directories.',
      kql: 'CloudAppEvents | where ActionType has_any ("UnisolateDevice","IsolateDevice","DefenderExclusion") | project Timestamp, ActionType, AccountDisplayName, RawEventData',
      guide: 'defender-xdr-custom-detection-guide' },
    { id: 'AV-212', pack: 'xdr', severity: 'high', mitre: 'T1566.002', tactic: 'Initial Access', sources: ['Purview UAL', 'Defender XDR'],
      title: 'Defender ThreatFinder Campaign Event (RecordType 34)',
      description: 'Microsoft Defender for Office 365 ThreatFinder flagged coordinated phishing/malware campaign activity.',
      fpNote: 'Authorized phishing simulation campaigns.',
      remediation: 'Correlate campaign ID across EmailEvents, UrlClickEvents, and recipient sign-ins.',
      kql: 'OfficeActivity | where RecordType == 34 | project TimeGenerated, Operation, UserId, AuditData',
      guide: 'defender-threat-explorer-export-guide' },
    { id: 'AV-213', pack: 'xdr', severity: 'medium', mitre: 'T1071.001', tactic: 'Collection', sources: ['Defender XDR'],
      title: 'High-Risk Archive or Executable Attachment (.zip/.7z/.rar/.vhd/.msi/.ps1)',
      description: 'Inbound EmailAttachmentInfo contains commonly abused container, installer, or script extensions.',
      fpNote: 'Legitimate software packages or compressed business archives from verified senders.',
      remediation: 'Inspect SHA-256 hash, Mark-of-the-Web, and detonated sandbox verdict before opening.',
      kql: 'EmailAttachmentInfo | where FileName matches "(?i)\\.(zip|7z|rar|vhd|vhdx|msi|ps1|bat|cmd|hta)$" | project Timestamp, SenderFromAddress, RecipientEmailAddress, FileName, SHA256',
      guide: 'defender-emailattachmentinfo-malware-kql' },
    { id: 'AV-214', pack: 'xdr', severity: 'critical', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Defender XDR', 'Purview UAL'],
      title: 'XDR Custom Detection Rule Modified or Deleted',
      description: 'Custom detection rule edited, disabled, or deleted—blinding automated SOC alerting.',
      fpNote: 'Planned detection engineering maintenance.',
      remediation: 'Restore rule from version-controlled KQL repository and audit editor account.',
      kql: 'OfficeActivity | where Operation has_any ("Set-CustomDetection","DeleteCustomDetection","DisableCustomDetection") | project TimeGenerated, UserId, ClientIP, Operation',
      guide: 'defender-xdr-custom-detection-guide' },

    // === v3.0 GRAPH API & INTUNE EXPANSION (3: AV-215..AV-217) ===
    { id: 'AV-215', pack: 'graph', severity: 'critical', mitre: 'T1098.005', tactic: 'Persistence', sources: ['Graph / Intune'],
      title: 'Graph API Authentication Methods Tampering',
      description: 'Write operation (POST/PATCH/DELETE) executed against /authentication/*Methods via Microsoft Graph API—programmatic FIDO2/TAP/MFA injection.',
      fpNote: 'Approved identity-onboarding automation.',
      remediation: 'Revoke calling app token, inspect newly registered methods, and restrict UserAuthenticationMethod.ReadWrite.All.',
      kql: 'MicrosoftGraphActivityLogs | where RequestMethod in ("POST","PATCH","PUT","DELETE") and RequestUri has "/authentication/" | project TimeGenerated, RequestMethod, RequestUri, AppId, IPAddress',
      guide: 'graph-activity-me-messages-scraping' },
    { id: 'AV-216', pack: 'graph', severity: 'high', mitre: 'T1562.001', tactic: 'Defense Evasion', sources: ['Graph / Intune'],
      title: 'Intune Proactive Remediation Script Modified',
      description: 'Create/Patch/Delete performed on Intune DeviceHealthScript—can execute arbitrary SYSTEM scripts on managed endpoints.',
      fpNote: 'Scheduled Intune engineering updates.',
      remediation: 'Inspect script content, target assignment groups, and executing administrator session.',
      kql: 'IntuneAuditLogs | where ActivityType has "DeviceHealthScript" | project TimeGenerated, ActivityType, Actor, Resources',
      guide: 'intune-remediation-script-abuse-hunting' },
    { id: 'AV-217', pack: 'graph', severity: 'critical', mitre: 'T1567', tactic: 'Exfiltration', sources: ['Graph / Intune'],
      title: 'Graph API Mailbox Rule or Forwarding Write',
      description: 'POST/PATCH/PUT against /messageRules or /mailboxSettings via Graph API—creates stealth inbox rules outside Exchange PowerShell logs.',
      fpNote: 'Approved mail-management add-ins.',
      remediation: 'Audit user mailbox rules via Get-InboxRule -IncludeHidden and revoke suspicious OAuth apps.',
      kql: 'MicrosoftGraphActivityLogs | where RequestMethod in ("POST","PATCH","PUT") and RequestUri has_any ("/messageRules","/mailboxSettings") | project TimeGenerated, RequestMethod, RequestUri, AppId, IPAddress',
      guide: 'graph-activity-me-messages-scraping' },

    // === v3.0 MULTI-STAGE ATTACK CHAINS (3: AV-218..AV-220) ===
    { id: 'AV-218', pack: 'identity_gov', severity: 'critical', mitre: 'T1550.001', tactic: 'Persistence', sources: ['Entra Sign-In', 'Entra Audit'],
      title: 'Attack Chain: Device Code / AiTM → Rogue Device / PRT Persistence',
      description: 'Cross-event correlation: same actor triggered initial token compromise (AV-003/031/044/125) AND device registration (AV-062/190)—classic ROADtools PRT persistence surviving password resets.',
      fpNote: 'Rare corporate onboarding right after risky VPN sign-in.',
      remediation: 'Immediately delete unauthorized device objects, revoke all refresh tokens/PRTs, and enforce CA blocking device code flow.',
      kql: 'let Risky=SigninLogs | where RiskLevelDuringSignIn in ("high","medium") | distinct UserPrincipalName; AuditLogs | where OperationName in ("Register device","Add device") and tostring(InitiatedBy) has_any (Risky)',
      guide: 'add-device-entra-join-persistence-forensics' },
    { id: 'AV-219', pack: 'identity_gov', severity: 'critical', mitre: 'T1556.006', tactic: 'Persistence', sources: ['Entra Sign-In', 'Entra Audit', 'Graph / Intune'],
      title: 'Attack Chain: Identity Compromise → Passkey / TAP / Graph MFA Injection',
      description: 'Cross-event correlation: same actor triggered initial compromise AND registered/deleted Passkeys, TAPs, or called Graph /authentication/*Methods (AV-181/182/183/215).',
      fpNote: 'IT-assisted recovery during legitimate lockout.',
      remediation: 'Remove unauthorized FIDO2/Passkey/TAP credentials, revoke sessions, and force in-person identity verification.',
      kql: 'let Risky=SigninLogs | where ResultType in ("50074","53004","70016") | distinct UserPrincipalName; AuditLogs | where OperationName has_any ("passkey","FIDO2","Temporary Access Pass") and tostring(InitiatedBy) has_any (Risky)',
      guide: 'kql-multi-stage-bec-chain-detection' },
    { id: 'AV-220', pack: 'identity_gov', severity: 'critical', mitre: 'T1530', tactic: 'Exfiltration', sources: ['Purview UAL', 'Graph / Intune'],
      title: 'Attack Chain: AI Agent / Copilot Access → Data Exfiltration',
      description: 'Cross-event correlation: same actor invoked Copilot/AI agents (AV-090/184/185/186/189) AND performed external sharing, upload, or bulk download.',
      fpNote: 'Executive or legal team sharing authorized AI-summarized deliverables.',
      remediation: 'Audit AccessedResources, revoke external links, and review DLP labels on referenced SharePoint/OneDrive files.',
      kql: 'let AiUsers=OfficeActivity | where Operation in ("CopilotInteraction","AIExecuteTool","AIInvokeAgent") | distinct UserId; OfficeActivity | where Operation in ("AnonymousLinkCreated","FileUploadedToCloud","FileDownloaded") and UserId in (AiUsers)',
      guide: 'copilotinteraction-purview-audit-logs' }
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

  // v2.0 Exact-Op Mappings (AV-109..AV-180)
  mapOps(['movetodeleteditems', 'softdelete'], 'AV-109');
  mapOps(['sendas', 'sendonbehalf'], 'AV-110');
  mapOps(['add-distributiongroupmember', 'update-distributiongroupmember'], 'AV-111');
  mapOps(['set-distributiongroup'], 'AV-112');
  mapOps(['set-mailuser'], 'AV-113');
  mapOps(['new-dynamicdistributiongroup', 'set-dynamicdistributiongroup'], 'AV-114');
  mapOps(['search-mailbox', 'search-mailboxauditlog'], 'AV-115');

  mapOps(['add service principal'], 'AV-127');
  mapOps(['add delegated permission grant'], 'AV-128');
  mapOps(['remove oauth2permissiongrant', 'remove delegated permission grant'], 'AV-129');
  mapOps(['add app role assignment grant to user'], 'AV-130');
  mapOps(['add app role assignment to service principal'], 'AV-131');

  mapOps(['filemalwaredetected'], 'AV-137');
  mapOps(['companylinkcreated', 'companylinkused'], 'AV-138');
  mapOps(['securelinkcreated', 'securelinkused'], 'AV-139');
  mapOps(['filedeletedsecondstagerecyclebin'], 'AV-140');
  mapOps(['fileversionsalldeleted', 'filemodifiedextended'], 'AV-141');
  mapOps(['accessrequestapproved'], 'AV-142');

  mapOps(['new-dlpcompliancepolicy', 'set-dlpcompliancepolicy', 'remove-dlpcompliancepolicy'], 'AV-147');
  mapOps(['new-dlpcompliancerule', 'set-dlpcompliancerule', 'remove-dlpcompliancerule'], 'AV-148');
  mapOps(['filecopiedtoremovablemedia'], 'AV-150');
  mapOps(['fileuploadedtocloud'], 'AV-151');
  mapOps(['fileprinted'], 'AV-152');
  mapOps(['add-retentioncompliancepolicy', 'set-retentioncompliancepolicy'], 'AV-153');
  mapOps(['sensitivitylabelapplied', 'sensitivitylabelupdated', 'aipsensitivitylabelaction'], 'AV-154');

  mapOps(['createdlppolicy', 'updatedlppolicy', 'deletedlppolicy'], 'AV-155');
  mapOps(['createapp', 'publishapp'], 'AV-156');
  mapOps(['botpublish', 'aiappinteraction'], 'AV-157');
  mapOps(['addworkspaceuser', 'updateworkspaceaccess', 'takeoverdataset'], 'AV-158');
  mapOps(['createsway', 'sharesway'], 'AV-159');

  // v3.0 Exact-Op Mappings (AV-181..AV-220)
  mapOps(['aiappinteraction'], 'AV-184');
  mapOps(['aiexecutetool'], 'AV-185');
  mapOps(['aiinvokeagent', 'agentinvoke'], 'AV-186');
  mapOps(['aiguardrail'], 'AV-187');
  mapOps(['createagent', 'updateagent', 'publishagent', 'copilotstudioagentcreated'], 'AV-188');
  mapOps(['register device', 'add registered device'], 'AV-190');
  mapOps(['set-externalinoutlook'], 'AV-191');
  mapOps(['set-transportconfig'], 'AV-192');
  mapOps(['set-mailboxfolderpermission'], 'AV-193');
  mapOps(['harddelete'], 'AV-194');
  mapOps(['add service principal credentials'], 'AV-201');
  mapOps(['update domain', 'set domain authentication', 'set-msoldomainauthentication'], 'AV-203');
  mapOps(['delete device', 'disable device'], 'AV-204');
  mapOps(['sharinglinkupdated'], 'AV-205');
  mapOps(['filesharedinteams', 'teamsfileshared'], 'AV-206');
  mapOps(['remove-retentioncompliancepolicy'], 'AV-210');
  mapOps(['exportcreated', 'searchexportdownloaded', 'caseexportdownloaded'], 'AV-209');
  mapOps(['exporttoexcel', 'deleteenvironment', 'retrievemultiple'], 'AV-160');

  mapOps(['new-tenantallowblocklistitems', 'set-tenantallowblocklistitems', 'remove-tenantallowblocklistitems'], 'AV-164');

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
    const hasXdrAlert = Boolean(flat.AlertId && (flat.Title || flat.Severity || flat.EntityType));
    const hasXdrProcess = Boolean(flat.ProcessCommandLine || (flat.InitiatingProcessFileName && flat.DeviceName));
    const hasXdrLdap = Boolean(flat.Query && (flat.ActionType === 'LDAP query' || flat.ActionType === 'SAMR query' || flat.QueryType));
    const hasProvisioning = Boolean(flat.ProvisioningSteps || flat.SourceIdentity || (flat.JobId && flat.TargetIdentity));
    const isDefenderXdr = hasXdrEmail || hasXdrClick || hasXdrAttach || hasXdrCloud || hasXdrIdentity || hasXdrAlert || hasXdrProcess || hasXdrLdap || hasProvisioning;

    const isGraphActivity = Boolean(flat.requestUri || flat.RequestUri || flat.responseStatusCode !== undefined || flat.ResponseStatusCode !== undefined);
    const isIntuneAudit = Boolean(flat.componentName || (flat.activityType && !flat.activityDisplayName) || /DeviceManagementScript|DeviceHealthScript|DeviceCompliancePolicy|Win32LobApp|MobileApp|DeviceEnrollmentConfiguration|EnrollmentProgramToken|BitLocker|ManagedDevice/i.test(String(flat.OperationName || flat.activityType || flat.displayName || '')));

    const isEntraSignIn = Boolean(flat.userPrincipalName || flat.ServicePrincipalId || flat.servicePrincipalId || flat.ipAddress || flat.conditionalAccessStatus || flat['status.errorCode'] !== undefined || flat.ResultType !== undefined);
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
      'AccountName',
      'AccountDisplayName',
      'ServicePrincipalName',
      'servicePrincipalName',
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
      'Title',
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
    const actorFileUploads = new Map();
    const ip50034Users = new Map();
    const ip50126Users = new Map();
    const actor500121Count = new Map();
    const sessionIps = new Map();
    const sessionOses = new Map();
    const nonInteractiveActorIps = new Map();
    const graphMsgActorCalls = new Map();
    const graphDirActorCalls = new Map();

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
        } else if (opLow === 'fileuploaded') {
          actorFileUploads.set(actorKey, (actorFileUploads.get(actorKey) || 0) + 1);
        }
        if (rec.errorCode === 500121) {
          actor500121Count.set(actorKey, (actor500121Count.get(actorKey) || 0) + 1);
        }
        const isNonInteractive = Boolean(rec.flat.isInteractive === false || String(rec.flat.isInteractive).toLowerCase() === 'false' || rec.flat.IsInteractive === false || String(rec.flat.IsInteractive).toLowerCase() === 'false' || rec.flat.TokenIssuerType !== undefined || String(rec.flat.TableName || '').toLowerCase() === 'aadnoninteractiveusersigninlogs');
        if (isPubIp && isNonInteractive) {
          if (!nonInteractiveActorIps.has(actorKey)) nonInteractiveActorIps.set(actorKey, new Set());
          nonInteractiveActorIps.get(actorKey).add(ip);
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
      if (uri && meth === 'GET') {
        const graphActorGroup = (actorKey && actorKey !== 'unknown') ? actorKey : (ip || 'graph');
        const gk = graphActorGroup + '|' + (ip || '');
        if (GRAPH_MSG_SCRAPE_RE.test(uri)) {
          graphMsgActorCalls.set(gk, (graphMsgActorCalls.get(gk) || 0) + 1);
        }
        if (GRAPH_DIR_DUMP_RE.test(uri)) {
          graphDirActorCalls.set(gk, (graphDirActorCalls.get(gk) || 0) + 1);
        }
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
        const isTrueVal = (v) => /^(true|1|yes)$/i.test(String(v === undefined || v === null ? '' : v).trim());
        const isNonEmptyVal = (v) => {
          const s = String(v === undefined || v === null ? '' : v).trim();
          return Boolean(s && !/^(false|0|null|none|\[\])$/i.test(s));
        };
        let stealthHit = false;
        const pPrefix = f['AuditData.Parameters.MoveToFolder'] !== undefined ||
          f['AuditData.Parameters.DeleteMessage'] !== undefined ||
          f['AuditData.Parameters.MarkAsRead'] !== undefined ||
          f['AuditData.Parameters.ForwardTo'] !== undefined ||
          f['AuditData.Parameters.RedirectTo'] !== undefined ||
          f['AuditData.Parameters.ForwardAsAttachmentTo'] !== undefined ||
          f['AuditData.Parameters.Name'] !== undefined
          ? 'AuditData.Parameters.'
          : 'Parameters.';

        const moveVal = String(f[pPrefix + 'MoveToFolder'] || '').trim();
        const ruleName = String(f[pPrefix + 'Name'] || '').trim();
        if (
          isTrueVal(f[pPrefix + 'DeleteMessage']) ||
          isTrueVal(f[pPrefix + 'MarkAsRead']) ||
          isNonEmptyVal(f[pPrefix + 'ForwardTo']) ||
          isNonEmptyVal(f[pPrefix + 'RedirectTo']) ||
          isNonEmptyVal(f[pPrefix + 'ForwardAsAttachmentTo']) ||
          INBOX_STEALTH_FOLDER_RE.test(moveVal) ||
          INBOX_HIDDEN_NAME_RE.test(ruleName)
        ) {
          stealthHit = true;
        } else {
          const rawParams = String(f['AuditData.Parameters'] || f.Parameters || '');
          if (rawParams) {
            const parts = rawParams.split(';');
            for (let p = 0; p < parts.length; p++) {
              const eqIdx = parts[p].indexOf('=');
              if (eqIdx === -1) continue;
              const pk = parts[p].slice(0, eqIdx).trim().toLowerCase();
              const pv = parts[p].slice(eqIdx + 1).trim();
              if ((pk === 'deletemessage' || pk === 'markasread') && isTrueVal(pv)) { stealthHit = true; break; }
              if ((pk === 'forwardto' || pk === 'redirectto' || pk === 'forwardasattachmentto') && isNonEmptyVal(pv)) { stealthHit = true; break; }
              if (pk === 'movetofolder' && INBOX_STEALTH_FOLDER_RE.test(pv)) { stealthHit = true; break; }
              if (pk === 'name' && INBOX_HIDDEN_NAME_RE.test(pv)) { stealthHit = true; break; }
            }
          }
          if (!stealthHit && op === 'updateinboxrules') {
            if (INBOX_UPDATE_TRUTHY_RE.test(blob) || INBOX_UPDATE_FWD_RE.test(blob) || INBOX_STEALTH_FOLDER_RE.test(blob)) {
              stealthHit = true;
            }
          }
          if (!stealthHit && (INBOX_STEALTH_FOLDER_RE.test(rec.target) || INBOX_HIDDEN_NAME_RE.test(rec.target))) {
            stealthHit = true;
          }
        }
        if (stealthHit) hitSet.add('AV-001');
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
          const graphActorGroup = (actorKey && actorKey !== 'unknown') ? actorKey : (rec.clientIp || 'graph');
          const gk = graphActorGroup + '|' + (rec.clientIp || '');
          if ((graphMsgActorCalls.get(gk) || 0) >= 3) hitSet.add('AV-101');
        }
        if (GRAPH_DRIVE_SCRAPE_RE.test(reqUri)) hitSet.add('AV-102');
        if ((reqMethod === 'POST' || reqMethod === 'PATCH' || reqMethod === 'PUT' || reqMethod === 'DELETE') && GRAPH_ROLE_PATH_RE.test(reqUri)) hitSet.add('AV-103');
        if ((respCode === 401 || respCode === 403) && HIGH_VALUE_GRAPH_RE.test(reqUri)) hitSet.add('AV-104');
      }
      if (rec.sourceType === 'Graph / Intune') {
        const intuneText = String(f.activityType || '') + ' ' + String(f.componentName || '') + ' ' + (reqUri ? '' : op);
        if (/devicemanagementscript|devicehealthscript|remediation/i.test(intuneText)) hitSet.add('AV-105');
        if (/\b(wipe|retire|delete manageddevice|remotelock|resetpasscode)\b/i.test(op)) hitSet.add('AV-107');
        if (/devicecompliancepolicy|deviceconfiguration|roledefinition/i.test(intuneText)) hitSet.add('AV-108');
      }
      if ((rec.sourceType === 'Graph / Intune' || rec.sourceType === 'Entra Audit') && /bitlocker|laps|devicelocalcredentials/i.test(op + ' ' + String(f.displayName || ''))) {
        hitSet.add('AV-106');
      }

      // === v2.0 RULES (AV-116..AV-180 non-exact-op conditions) ===
      if (op === 'mailitemsaccessed' && /isthrottled["'\s:=]+true/i.test(String(f['AuditData.OperationProperties.IsThrottled'] ? ('isthrottled=' + f['AuditData.OperationProperties.IsThrottled']) : (f['AuditData.OperationProperties'] || f.OperationProperties || blob)))) {
        hitSet.add('AV-116');
      }
      if (rec.errorCode === 50011) hitSet.add('AV-117');
      if (rec.errorCode === 500011 || rec.errorCode === 500014) hitSet.add('AV-118');
      if (rec.errorCode === 50058) hitSet.add('AV-119');
      if (rec.errorCode === 50072 || rec.errorCode === 50079) hitSet.add('AV-120');
      if (rec.errorCode === 53004) hitSet.add('AV-121');
      if (rec.errorCode === 65001 || rec.errorCode === 65004) hitSet.add('AV-122');
      if (rec.errorCode === 70011) hitSet.add('AV-123');
      if (rec.errorCode === 50097 || rec.errorCode === 50155) hitSet.add('AV-124');
      if (xfer.indexOf('password') !== -1 || /grant_type["'\s:=]+password/i.test(blob) || (String(f.authenticationRequirement || f.AuthenticationRequirement || '').toLowerCase() === 'singlefactorauthentication' && String(f.originalTransferMethod || '').toLowerCase() === 'password')) {
        hitSet.add('AV-125');
      }
      if (rec.errorCode === 700084 || rec.errorCode === 500133) hitSet.add('AV-126');

      if (op === 'admin registered security info' || /temporary access pass/i.test(String(f.resultReason || f.ResultReason || blob))) {
        hitSet.add('AV-132');
      }
      if (op === 'admin deleted security info' || op === 'user deleted security info') hitSet.add('AV-133');
      if (op.indexOf('federated identity credential') !== -1 || (/certificates and secrets|update application/i.test(op) && /federatedidentitycredential/i.test(blob))) {
        hitSet.add('AV-134');
      }
      if (op.indexOf('stsrefreshtokenvalidfrom') !== -1) hitSet.add('AV-135');
      if (String(f.category || '').toLowerCase() === 'attributemanagement' || op.indexOf('custom security attribute') !== -1) {
        hitSet.add('AV-136');
      }

      if (wl === 'microsoftteams' || op.indexOf('teams') !== -1) {
        if (op === 'teamcreated' || op === 'channeladded') hitSet.add('AV-143');
        if (op === 'messageedited' || op === 'messagedeleted') hitSet.add('AV-144');
        if (op === 'calldetail' || op === 'meetingdetail') hitSet.add('AV-145');
      }
      if (op === 'fileuploaded' && (actorFileUploads.get(actorKey) || 0) >= 5) hitSet.add('AV-146');

      if (op === 'new-compliancesearchaction' && /(purge|export)/i.test(String(f['AuditData.Parameters'] || f.Parameters || blob))) {
        hitSet.add('AV-149');
      }

      if (f.AlertId && /(high|critical)/i.test(String(f.Severity || f.AlertSeverity || ''))) hitSet.add('AV-161');
      if (f.ProcessCommandLine && SUSPICIOUS_PROC_RE.test(String(f.ProcessCommandLine))) hitSet.add('AV-162');
      if (f.Query && (op === 'ldap query' || op === 'samr query' || String(f.QueryType || '').toLowerCase() === 'ldap')) hitSet.add('AV-163');
      if (f.ServicePrincipalId || f.servicePrincipalId || String(f.TableName || '').toLowerCase() === 'aadserviceprincipalsigninlogs') {
        const spErr = rec.errorCode;
        const spRisk = String(f.riskLevelDuringSignIn || f.RiskLevelDuringSignIn || '').toLowerCase();
        if ((spErr !== null && spErr !== 0) || spRisk === 'high' || spRisk === 'medium' || (rec.clientIp && !PRIVATE_IP_RE.test(rec.clientIp))) {
          hitSet.add('AV-165');
        }
      }
      if (nonInteractiveActorIps.has(actorKey) && nonInteractiveActorIps.get(actorKey).size >= 2) {
        const isNI = Boolean(f.isInteractive === false || String(f.isInteractive).toLowerCase() === 'false' || f.IsInteractive === false || String(f.IsInteractive).toLowerCase() === 'false' || f.TokenIssuerType !== undefined || String(f.TableName || '').toLowerCase() === 'aadnoninteractiveusersigninlogs');
        if (isNI) hitSet.add('AV-166');
      }

      if (rec.sourceType === 'Graph / Intune') {
        const intuneOpsText = String(f.activityType || '') + ' ' + String(f.componentName || '') + ' ' + (reqUri ? '' : op);
        if (/win32lobapp|mobileapp/i.test(intuneOpsText)) hitSet.add('AV-167');
        if (/deviceenrollmentconfiguration|enrollmentprogramtoken/i.test(intuneOpsText)) hitSet.add('AV-168');
      }
      if (reqUri && reqMethod === 'GET') {
        if (GRAPH_SEC_RECON_RE.test(reqUri)) hitSet.add('AV-169');
        if (GRAPH_DIR_DUMP_RE.test(reqUri)) {
          const graphActorGroup = (actorKey && actorKey !== 'unknown') ? actorKey : (rec.clientIp || 'graph');
          const gk = graphActorGroup + '|' + (rec.clientIp || '');
          if ((graphDirActorCalls.get(gk) || 0) >= 3) hitSet.add('AV-170');
        }
      }

      if (op.indexOf('confirm user compromised') !== -1 || op.indexOf('dismiss user risk') !== -1 || op.indexOf('dismiss sign-in risk') !== -1) {
        hitSet.add('AV-171');
      }
      if (op.indexOf('roleassignmentschedulerequests') !== -1 || op.indexOf('outside of pim') !== -1 || op.indexOf('pim activation') !== -1) {
        hitSet.add('AV-172');
      }
      if (BREAK_GLASS_RE.test(rec.actor)) hitSet.add('AV-173');
      if (op.indexOf('administrative unit') !== -1 || op.indexOf('scoped role') !== -1) hitSet.add('AV-174');
      if (f.ProvisioningSteps || f.SourceIdentity || op.indexOf('provisioning') !== -1 || String(f.TableName || '').toLowerCase() === 'aadprovisioninglogs' || op.indexOf('pass-through authentication') !== -1 || op.indexOf('adsync') !== -1) {
        hitSet.add('AV-180');
      }

      // === v3.0 NON-EXACT-OP RULES (AV-181..AV-217) ===
      const fullTextLower = rec.searchBlob;
      if ((op.indexOf('passkey') !== -1 || op.indexOf('fido2') !== -1) && (op.indexOf('register') !== -1 || op.indexOf('add') !== -1)) {
        hitSet.add('AV-181');
      } else if (op.indexOf('security info') !== -1 && /(fido2|passkey)/i.test(fullTextLower) && op.indexOf('delete') === -1) {
        hitSet.add('AV-181');
      }
      if (op.indexOf('temporary access pass') !== -1 || /temporaryaccesspass/i.test(fullTextLower)) {
        hitSet.add('AV-182');
      }
      if (op.indexOf('deleted security info') !== -1 || op.indexOf('delete passkey') !== -1 || op.indexOf('delete fido2') !== -1 || op.indexOf('removed authenticator') !== -1) {
        hitSet.add('AV-183');
      }
      if (op === 'copilotinteraction' && /(accessedresources)/i.test(fullTextLower) && /(wire|invoice|payroll|password|m&a|board|confidential|secret)/i.test(fullTextLower)) {
        hitSet.add('AV-189');
      }
      if (/(roadtools|roadtx)/i.test(fullTextLower)) hitSet.add('AV-190');

      if (rec.errorCode === 50005) hitSet.add('AV-195');
      if (rec.errorCode === 50013) hitSet.add('AV-196');
      if (rec.errorCode === 50148) hitSet.add('AV-197');
      if (rec.errorCode === 650057) hitSet.add('AV-198');
      if (rec.errorCode === 7000112) hitSet.add('AV-199');
      if (rec.errorCode === 50132) hitSet.add('AV-200');

      if (op.indexOf('consent policy') !== -1 || op.indexOf('update consent') !== -1) hitSet.add('AV-202');
      if (op === 'messagedeleted' && String(rec.workload || '').toLowerCase().indexOf('teams') !== -1) hitSet.add('AV-207');
      if (Number(f['AuditData.RecordType'] || f.RecordType) === 63 || (op === 'dlprulematch' && String(f.EndpointDlpAction || f['AuditData.EndpointDlpAction'] || '').length > 0)) {
        hitSet.add('AV-208');
      }
      if (op.indexOf('unisolatedevice') !== -1 || op.indexOf('isolatedevice') !== -1 || op.indexOf('defenderexclusion') !== -1) {
        hitSet.add('AV-211');
      }
      if (Number(f['AuditData.RecordType'] || f.RecordType) === 34) hitSet.add('AV-212');
      if (f.FileName && /\.(zip|7z|rar|vhd|vhdx|msi|ps1|bat|cmd|hta)$/i.test(String(f.FileName))) {
        hitSet.add('AV-213');
      }
      if (op.indexOf('set-customdetection') !== -1 || op.indexOf('deletecustomdetection') !== -1 || op.indexOf('disablecustomdetection') !== -1) {
        hitSet.add('AV-214');
      }
      const gMethod = String(f.RequestMethod || f.requestMethod || '').toUpperCase();
      const gUri = String(f.RequestUri || f.requestUri || '');
      if (['POST', 'PATCH', 'PUT', 'DELETE'].indexOf(gMethod) !== -1 && /\/authentication\//i.test(gUri)) {
        hitSet.add('AV-215');
      }
      if (op.indexOf('devicehealthscript') !== -1 || String(f.componentName || '').toLowerCase() === 'devicehealthscript') {
        hitSet.add('AV-216');
      }
      if (['POST', 'PATCH', 'PUT'].indexOf(gMethod) !== -1 && /(\/messagerules|\/mailboxsettings)/i.test(gUri)) {
        hitSet.add('AV-217');
      }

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

    // === MULTI-STAGE KILL-CHAIN CORRELATION PASS (AV-175..AV-179) ===
    const actorRuleSets = new Map();
    const actorResetEpoch = new Map();
    for (let i = 0; i < records.length; i++) {
      const rec = records[i];
      const ak = rec.actor.toLowerCase();
      if (!ak || ak === 'unknown') continue;
      if (!actorRuleSets.has(ak)) actorRuleSets.set(ak, new Set());
      const rs = actorRuleSets.get(ak);
      for (let h = 0; h < rec.detections.length; h++) rs.add(rec.detections[h]);
      const op = rec.operation.toLowerCase();
      if (op.indexOf('reset user password') !== -1 || op.indexOf('reset password') !== -1 || op.indexOf('stsrefreshtokenvalidfrom') !== -1) {
        if (!actorResetEpoch.has(ak)) actorResetEpoch.set(ak, rec.epochMs || 1);
      }
    }

    const hasAny = (set, ids) => ids.some((id) => set.has(id));
    function attachChainRule(recIdx, ruleId) {
      if (!allowRule(ruleId)) return;
      const rec = records[recIdx];
      if (rec.detections.indexOf(ruleId) !== -1) return;
      rec.detections.push(ruleId);
      rec.detections.sort((a, b) => SEVERITY_RANK[RULE_BY_ID[b].severity] - SEVERITY_RANK[RULE_BY_ID[a].severity] || (a < b ? -1 : 1));
      ruleHits[ruleId].matchedIndexes.push(recIdx);
      if (SEVERITY_RANK[RULE_BY_ID[ruleId].severity] > SEVERITY_RANK[rec.maxSeverity]) {
        rec.maxSeverity = RULE_BY_ID[ruleId].severity;
      }
    }

    const INIT_RISK = ['AV-002', 'AV-003', 'AV-006', 'AV-031', 'AV-044', 'AV-093', 'AV-125'];
    const BEC_PERSIST = ['AV-001', 'AV-007', 'AV-008', 'AV-016', 'AV-024', 'AV-027', 'AV-110', 'AV-116'];
    const MFA_OAUTH_PERSIST = ['AV-004', 'AV-005', 'AV-061', 'AV-128', 'AV-131', 'AV-132', 'AV-133', 'AV-134'];
    const RECON_RULES = ['AV-007', 'AV-066', 'AV-101', 'AV-115', 'AV-116', 'AV-163', 'AV-169', 'AV-170'];
    const EXFIL_RULES = ['AV-008', 'AV-010', 'AV-070', 'AV-075', 'AV-087', 'AV-088', 'AV-102', 'AV-138', 'AV-150', 'AV-151'];
    const PRIVESC_RULES = ['AV-011', 'AV-030', 'AV-050', 'AV-061', 'AV-131', 'AV-172', 'AV-174'];
    const EVASION_RULES = ['AV-012', 'AV-015', 'AV-019', 'AV-021', 'AV-029', 'AV-052', 'AV-053', 'AV-080', 'AV-081', 'AV-082', 'AV-147', 'AV-164', 'AV-171', 'AV-191', 'AV-194', 'AV-214'];
    const DEVICE_PRT_RULES = ['AV-062', 'AV-190'];
    const PASSKEY_TAP_RULES = ['AV-181', 'AV-182', 'AV-183', 'AV-215'];
    const AI_ACCESS_RULES = ['AV-090', 'AV-184', 'AV-185', 'AV-186', 'AV-189'];

    for (let i = 0; i < records.length; i++) {
      const rec = records[i];
      const ak = rec.actor.toLowerCase();
      const rs = actorRuleSets.get(ak);
      if (!rs) continue;
      const curSet = new Set(rec.detections);
      if (hasAny(rs, INIT_RISK) && hasAny(rs, BEC_PERSIST) && (hasAny(curSet, BEC_PERSIST) || hasAny(curSet, INIT_RISK))) {
        attachChainRule(i, 'AV-175');
      }
      if (hasAny(rs, INIT_RISK) && hasAny(rs, MFA_OAUTH_PERSIST) && (hasAny(curSet, MFA_OAUTH_PERSIST) || hasAny(curSet, INIT_RISK))) {
        attachChainRule(i, 'AV-176');
      }
      if (hasAny(rs, RECON_RULES) && hasAny(rs, EXFIL_RULES) && (hasAny(curSet, EXFIL_RULES) || hasAny(curSet, RECON_RULES))) {
        attachChainRule(i, 'AV-177');
      }
      if (hasAny(rs, PRIVESC_RULES) && hasAny(rs, EVASION_RULES) && (hasAny(curSet, EVASION_RULES) || hasAny(curSet, PRIVESC_RULES))) {
        attachChainRule(i, 'AV-178');
      }
      if (actorResetEpoch.has(ak) && (rec.errorCode === 50173 || rec.errorCode === 50133)) {
        attachChainRule(i, 'AV-179');
      }
      if (hasAny(rs, INIT_RISK) && hasAny(rs, DEVICE_PRT_RULES) && (hasAny(curSet, DEVICE_PRT_RULES) || hasAny(curSet, INIT_RISK))) {
        attachChainRule(i, 'AV-218');
      }
      if (hasAny(rs, INIT_RISK) && hasAny(rs, PASSKEY_TAP_RULES) && (hasAny(curSet, PASSKEY_TAP_RULES) || hasAny(curSet, INIT_RISK))) {
        attachChainRule(i, 'AV-219');
      }
      if (hasAny(rs, AI_ACCESS_RULES) && hasAny(rs, EXFIL_RULES) && (hasAny(curSet, AI_ACCESS_RULES) || hasAny(curSet, EXFIL_RULES))) {
        attachChainRule(i, 'AV-220');
      }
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
      .replace(/(?<![\d.])(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?![\d.])/g, function (match, a, b, c, d) {
        if (Number(a) > 255 || Number(b) > 255 || Number(c) > 255 || Number(d) > 255) return match;
        return a + '.' + b + '.' + c + '[.]' + d;
      })
      .replace(/([a-z0-9-]+)\.([a-z0-9]{2,})(?=[\/:?#\s]|$)/gi, function (match, label, ext, offset, str) {
        if (/^\d+$/.test(ext)) return match;
        const before = str.slice(0, offset);
        const tokenStart = Math.max(
          before.lastIndexOf(' '),
          before.lastIndexOf('\t'),
          before.lastIndexOf('\n'),
          before.lastIndexOf('"'),
          before.lastIndexOf("'")
        ) + 1;
        const tokenPrefix = before.slice(tokenStart);
        const lowPrefix = tokenPrefix.toLowerCase();
        const lastSchemeIdx = Math.max(lowPrefix.lastIndexOf('hxxps://'), lowPrefix.lastIndexOf('hxxp://'));
        if (lastSchemeIdx !== -1) {
          const afterScheme = tokenPrefix.slice(lastSchemeIdx).replace(/^hxxps?:\/\//i, '');
          if (/[\/?#]/.test(afterScheme)) return match;
        } else if (NON_URL_FILE_EXT_SET.has(ext.toLowerCase())) {
          return match;
        }
        return label + '[.]' + ext;
      });
  }

  function buildIntelligence(records, findings) {
    const actorMap = new Map();
    const sessionMap = new Map();
    const tacticTechs = new Map();

    findings.forEach((f) => {
      const t = f.rule.tactic;
      if (!tacticTechs.has(t)) tacticTechs.set(t, new Set());
      tacticTechs.get(t).add(f.rule.mitre);
    });

    for (let i = 0; i < records.length; i++) {
      const r = records[i];
      if (r.sessionId) {
        if (!sessionMap.has(r.sessionId)) {
          sessionMap.set(r.sessionId, { sessionId: r.sessionId, actors: new Set(), ips: new Set(), oses: new Set(), apps: new Set(), count: 0, flagged: 0, firstSeen: r.timestamp, lastSeen: r.timestamp });
        }
        const s = sessionMap.get(r.sessionId);
        s.count++;
        if (r.detections.length > 0) s.flagged++;
        if (r.actor && r.actor !== 'Unknown') s.actors.add(r.actor);
        if (r.clientIp && !PRIVATE_IP_RE.test(r.clientIp)) s.ips.add(r.clientIp);
        const osFam = detectOsFamily(r.userAgent);
        if (osFam) s.oses.add(osFam);
        if (r.clientApp) s.apps.add(r.clientApp);
        if (r.timestamp) {
          if (!s.firstSeen || r.timestamp < s.firstSeen) s.firstSeen = r.timestamp;
          if (!s.lastSeen || r.timestamp > s.lastSeen) s.lastSeen = r.timestamp;
        }
      }

      if (!r.actor || r.actor === 'Unknown') continue;
      if (!actorMap.has(r.actor)) {
        actorMap.set(r.actor, {
          actor: r.actor, eventCount: 0, flaggedCount: 0, maxRank: 0,
          rules: new Set(), tactics: new Set(), schemas: new Set(),
          ips: new Set(), countries: new Set(), chainRules: new Set(),
          firstEpoch: 0, lastEpoch: 0, firstSeen: '', lastSeen: ''
        });
      }
      const a = actorMap.get(r.actor);
      a.eventCount++;
      a.schemas.add(r.sourceType);
      if (r.clientIp && !PRIVATE_IP_RE.test(r.clientIp)) a.ips.add(r.clientIp);
      if (r.country) a.countries.add(r.country.toUpperCase());
      if (r.epochMs > 0) {
        if (!a.firstEpoch || r.epochMs < a.firstEpoch) { a.firstEpoch = r.epochMs; a.firstSeen = r.timestamp; }
        if (!a.lastEpoch || r.epochMs > a.lastEpoch) { a.lastEpoch = r.epochMs; a.lastSeen = r.timestamp; }
      }
      if (r.detections.length > 0) {
        a.flaggedCount++;
        if (SEVERITY_RANK[r.maxSeverity] > a.maxRank) a.maxRank = SEVERITY_RANK[r.maxSeverity];
        r.detections.forEach((rid) => {
          a.rules.add(rid);
          if (RULE_BY_ID[rid]) a.tactics.add(RULE_BY_ID[rid].tactic);
          if (rid === 'AV-175' || rid === 'AV-176' || rid === 'AV-177' || rid === 'AV-178' || rid === 'AV-179' || rid === 'AV-218' || rid === 'AV-219' || rid === 'AV-220') {
            a.chainRules.add(rid);
          }
        });
      }
    }

    const actorRiskProfiles = Array.from(actorMap.values()).map((a) => {
      const stages = KILLCHAIN_ORDER.filter((st) => a.tactics.has(st));
      let score = 0;
      score += a.maxRank * 10; // up to 40
      score += Math.min(25, a.rules.size * 4); // up to 25
      score += Math.min(20, stages.length * 5); // up to 20
      score += Math.min(10, a.chainRules.size * 5); // up to 10
      score += (a.countries.size >= 2 || a.ips.size >= 3) ? 5 : 0; // up to 5
      score = Math.min(100, Math.round(score));
      const tier = score >= 75 ? 'critical' : (score >= 50 ? 'high' : (score >= 25 ? 'medium' : 'low'));
      const durationMin = (a.firstEpoch && a.lastEpoch && a.lastEpoch >= a.firstEpoch)
        ? Math.max(0, Math.round((a.lastEpoch - a.firstEpoch) / 60000))
        : 0;
      return {
        actor: a.actor,
        riskScore: score,
        tier: tier,
        eventCount: a.eventCount,
        flaggedCount: a.flaggedCount,
        rulesFired: Array.from(a.rules).sort(),
        chainRules: Array.from(a.chainRules).sort(),
        stages: stages,
        schemas: Array.from(a.schemas),
        ipCount: a.ips.size,
        countryCount: a.countries.size,
        firstSeen: a.firstSeen,
        lastSeen: a.lastSeen,
        durationMinutes: durationMin
      };
    }).sort((x, y) => y.riskScore - x.riskScore || y.flaggedCount - x.flaggedCount);

    const attackChains = actorRiskProfiles
      .filter((p) => p.chainRules.length > 0 || p.stages.length >= 3)
      .map((p) => ({
        actor: p.actor,
        riskScore: p.riskScore,
        tier: p.tier,
        stages: p.stages,
        chainRules: p.chainRules,
        schemas: p.schemas,
        durationMinutes: p.durationMinutes,
        firstSeen: p.firstSeen,
        lastSeen: p.lastSeen
      }));

    const sessionPivots = Array.from(sessionMap.values())
      .filter((s) => s.ips.size >= 2 || s.oses.size >= 2 || s.flagged >= 2)
      .map((s) => ({
        sessionId: s.sessionId,
        actors: Array.from(s.actors),
        ips: Array.from(s.ips),
        oses: Array.from(s.oses),
        apps: Array.from(s.apps),
        eventCount: s.count,
        flaggedCount: s.flagged,
        suspiciousFlip: s.ips.size >= 2 || s.oses.size >= 2,
        firstSeen: s.firstSeen,
        lastSeen: s.lastSeen
      }))
      .sort((a, b) => (b.suspiciousFlip ? 1 : 0) - (a.suspiciousFlip ? 1 : 0) || b.ips.length - a.ips.length || b.flaggedCount - a.flaggedCount);

    const mitreCoverage = Array.from(tacticTechs.entries()).map(([tactic, set]) => ({
      tactic: tactic,
      techniques: Array.from(set).sort()
    }));

    const timelineMoments = [];
    const seenTacticMoment = new Set();
    for (let i = 0; i < records.length; i++) {
      const r = records[i];
      if (!r.detections.length) continue;
      const topRule = RULE_BY_ID[r.detections[0]];
      if (!topRule) continue;
      const key = topRule.tactic + ':' + r.actor;
      if (seenTacticMoment.has(key) && topRule.severity !== 'critical') continue;
      seenTacticMoment.add(key);
      timelineMoments.push({
        timestamp: r.timestamp || ('Event #' + (i + 1)),
        severity: r.maxSeverity,
        tactic: topRule.tactic,
        mitre: topRule.mitre,
        ruleId: topRule.id,
        actor: r.actor,
        operation: r.operation,
        clientIp: r.clientIp || '',
        schema: r.sourceType
      });
      if (timelineMoments.length >= 25) break;
    }

    const totalChainHits = findings.filter((f) => ['AV-175', 'AV-176', 'AV-177', 'AV-178', 'AV-179', 'AV-218', 'AV-219', 'AV-220'].indexOf(f.rule.id) !== -1).length;
    const peakRisk = actorRiskProfiles.length ? actorRiskProfiles[0].riskScore : 0;
    const hasCrit = findings.some((f) => f.rule.severity === 'critical');
    const hasHigh = findings.some((f) => f.rule.severity === 'high');
    const verdict = (totalChainHits > 0 || peakRisk >= 75 || (hasCrit && attackChains.length > 0))
      ? 'CRITICAL CONTAINMENT REQUIRED'
      : (hasCrit || peakRisk >= 50 ? 'HIGH-PRIORITY TRIAGE' : (hasHigh || peakRisk >= 25 ? 'MODERATE REVIEW' : 'LOW / BASELINE'));
    const confidence = (totalChainHits > 0 || sessionPivots.some((s) => s.suspiciousFlip))
      ? 'High (Multi-Signal Correlated)'
      : (findings.length >= 3 ? 'Medium (Multiple Rule Hits)' : (findings.length > 0 ? 'Low (Single Signal)' : 'Baseline'));

    const actionSet = new Set();
    const packHitSet = new Set(findings.map((f) => f.rule.pack));
    if (peakRisk >= 75 || totalChainHits > 0 || packHitSet.has('entra') || packHitSet.has('core')) {
      actionSet.add('Revoke active refresh tokens and PRTs (Revoke-MgUserSignInSession) for high-risk actors and require re-authentication from managed devices.');
    }
    if (findings.some((f) => ['AV-181', 'AV-182', 'AV-183', 'AV-004', 'AV-215', 'AV-219'].indexOf(f.rule.id) !== -1)) {
      actionSet.add('Audit and remove unauthorized Passkey/FIDO2 keys, Temporary Access Passes (TAPs), or Authenticator apps added via Portal or Graph API.');
    }
    if (findings.some((f) => ['AV-190', 'AV-062', 'AV-218'].indexOf(f.rule.id) !== -1)) {
      actionSet.add('Disable/delete rogue Entra device objects to eliminate persistent Primary Refresh Tokens (PRTs) and block device-code flow via Conditional Access.');
    }
    if (packHitSet.has('exchange') || findings.some((f) => ['AV-001', 'AV-008', 'AV-217'].indexOf(f.rule.id) !== -1)) {
      actionSet.add('Inspect hidden inbox rules (Get-InboxRule -IncludeHidden), mailbox forwarding, and transport rules created via Exchange or Graph API.');
    }
    if (packHitSet.has('oauth') || findings.some((f) => ['AV-005', 'AV-201', 'AV-202', 'AV-203'].indexOf(f.rule.id) !== -1)) {
      actionSet.add('Review illicit OAuth consent grants, newly added Service Principal secrets/certs, and federated domain signing certificates.');
    }
    if (packHitSet.has('ai_agents') || findings.some((f) => ['AV-090', 'AV-184', 'AV-185', 'AV-189', 'AV-220'].indexOf(f.rule.id) !== -1)) {
      actionSet.add('Audit Copilot AccessedResources, AIExecTool/AIInvokeAgent permissions, and external connectors on newly published Copilot Studio agents.');
    }
    if (packHitSet.has('collab') || packHitSet.has('purview')) {
      actionSet.add('Revoke exposed anonymous/external sharing links, verify DLP & retention policies remain intact, and preserve evidence via Purview eDiscovery hold.');
    }
    if (packHitSet.has('xdr') || packHitSet.has('graph')) {
      actionSet.add('Validate Defender XDR custom detection rules, device isolation state, AV exclusions, and Intune proactive remediation scripts.');
    }
    if (actionSet.size === 0) {
      actionSet.add('No urgent containment triggers fired; archive SHA-256 digest and monitor baseline telemetry.');
    }

    const executiveBrief = {
      verdict: verdict,
      confidence: confidence,
      totalChainHits: totalChainHits,
      totalRuleHits: findings.reduce((acc, f) => acc + f.count, 0),
      recommendedActions: Array.from(actionSet)
    };

    return { actorRiskProfiles, attackChains, sessionPivots, mitreCoverage, timelineMoments, executiveBrief };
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
    const intel = buildIntelligence(records, findings);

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
    const maxRiskScore = intel.actorRiskProfiles.length ? intel.actorRiskProfiles[0].riskScore : 0;

    return {
      records: records,
      findings: findings,
      iocs: iocs,
      actorRiskProfiles: intel.actorRiskProfiles,
      attackChains: intel.attackChains,
      sessionPivots: intel.sessionPivots,
      mitreCoverage: intel.mitreCoverage,
      timelineMoments: intel.timelineMoments,
      executiveBrief: intel.executiveBrief,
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
        attackChainsDetected: intel.attackChains.length,
        sessionPivotsDetected: intel.sessionPivots.length,
        maxRiskScore: maxRiskScore,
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
      const dynVals = sortedDyn.map((k) => {
        const v = r.flat[k];
        if (!shouldDefang || v === null || v === undefined) return v;
        if (DEFANG_CSV_KEY_RE.test(k) || (typeof v === 'string' && /^https?:\/\//i.test(v.trim()))) {
          return defang(v);
        }
        return v;
      });
      lines.push(baseVals.concat(dynVals).map(sanitizeCsvCell).join(','));
    }
    return lines.join('\r\n');
  }

  function toKqlPack(analysis) {
    const topActors = (analysis.actorRiskProfiles || []).slice(0, 10).map((a) => '"' + a.actor.replace(/"/g, '') + '"');
    const topIps = (analysis.iocs && analysis.iocs.ips ? analysis.iocs.ips : []).filter((x) => !PRIVATE_IP_RE.test(x.value)).slice(0, 15).map((x) => '"' + x.value.replace(/"/g, '') + '"');
    const topSessions = (analysis.sessionPivots || []).slice(0, 10).map((s) => '"' + String(s.sessionId).replace(/"/g, '') + '"');
    const brief = analysis.executiveBrief || {};
    const lines = [
      '// AuditVane v3.0 Generated Sentinel & Defender XDR Hunting Pack',
      '// Generated: ' + new Date().toISOString() + ' (100% Client-Side)',
      '// Verdict: ' + (brief.verdict || 'N/A') + ' | Confidence: ' + (brief.confidence || 'N/A'),
      '// Triggered Rules: ' + (analysis.findings ? analysis.findings.length : 0) + ' of ' + DETECTION_RULES.length,
      ...(topActors.length ? ['let SuspectActors = dynamic([' + topActors.join(', ') + ']);'] : []),
      ...(topIps.length ? ['let SuspectIPs = dynamic([' + topIps.join(', ') + ']);'] : []),
      ...(topSessions.length ? ['let SuspectSessions = dynamic([' + topSessions.join(', ') + ']);'] : []),
      ''
    ];
    if (topActors.length || topIps.length) {
      lines.push('// [CROSS-TABLE PIVOT] Unified M365 / Entra / Graph Activity Sweep');
      const filters = [];
      if (topActors.length) filters.push('UserId in~ (SuspectActors)');
      if (topIps.length) filters.push('ClientIP in (SuspectIPs)');
      lines.push('union isfuzzy=true OfficeActivity, SigninLogs, AuditLogs, MicrosoftGraphActivityLogs | where TimeGenerated > ago(14d) | where ' + filters.join(' or ') + ' | project TimeGenerated, Type, Operation, UserId, UserPrincipalName, ClientIP, IPAddress | sort by TimeGenerated asc');
      lines.push('');
    }
    (analysis.findings || []).forEach((f) => {
      lines.push('// [' + f.rule.severity.toUpperCase() + '] ' + f.rule.id + ': ' + f.rule.title + ' (' + f.rule.mitre + ') — ' + f.count + ' hit(s)');
      lines.push(f.rule.kql);
      lines.push('');
    });
    return lines.join('\n');
  }

  function toSplunkPack(analysis) {
    const topActors = (analysis.actorRiskProfiles || []).slice(0, 10).map((a) => '"' + a.actor.replace(/"/g, '') + '"');
    const topIps = (analysis.iocs && analysis.iocs.ips ? analysis.iocs.ips : []).filter((x) => !PRIVATE_IP_RE.test(x.value)).slice(0, 15).map((x) => '"' + x.value.replace(/"/g, '') + '"');
    const brief = analysis.executiveBrief || {};
    const lines = [
      '`comment("AuditVane v3.0 Generated Splunk SPL Hunting Pack")`',
      '`comment("Generated: ' + new Date().toISOString() + ' | Verdict: ' + (brief.verdict || 'N/A') + '")`',
      '`comment("Triggered Rules: ' + (analysis.findings ? analysis.findings.length : 0) + ' of ' + DETECTION_RULES.length + '")`',
      ''
    ];
    if (topActors.length || topIps.length) {
      const clauses = [];
      if (topActors.length) clauses.push('(UserId IN (' + topActors.join(', ') + ') OR userPrincipalName IN (' + topActors.join(', ') + '))');
      if (topIps.length) clauses.push('(ClientIP IN (' + topIps.join(', ') + ') OR ipAddress IN (' + topIps.join(', ') + '))');
      lines.push('`comment("Cross-Source Pivot Query (Adjust index names to match environment)")`');
      lines.push('(index=o365 OR index=m365 OR index=entra OR index=defender) (' + clauses.join(' OR ') + ') | sort 0 _time | table _time index sourcetype Operation activityDisplayName UserId userPrincipalName ClientIP ipAddress');
      lines.push('');
    }
    (analysis.findings || []).forEach((f) => {
      const r = f.rule;
      const idx = r.sources.indexOf('Defender XDR') !== -1 ? 'index=defender' : (r.sources.indexOf('Graph / Intune') !== -1 ? 'index=graph' : (r.sources.indexOf('Entra Sign-In') !== -1 || r.sources.indexOf('Entra Audit') !== -1 ? 'index=entra' : 'index=o365'));
      const terms = (r.mitre || '') + ' ' + r.id;
      const opHint = r.kql.match(/Operation(?:Name)?\s*(?:==|has|in)\s*([^|]+)/i);
      const cond = opHint ? opHint[1].trim().replace(/[()"]/g, ' ').replace(/,\s*/g, ' OR ').replace(/\s+/g, ' ').trim() : ('"' + r.title.split(' ')[0].replace(/"/g, '') + '"');
      lines.push('`comment("[' + r.severity.toUpperCase() + '] ' + r.id + ': ' + r.title.replace(/"/g, "'") + ' (' + terms + ') — ' + f.count + ' hit(s)")`');
      lines.push(idx + ' (' + cond + ') | stats count values(ClientIP) as src_ips values(UserId) as actors by Operation, sourcetype | sort - count');
      lines.push('');
    });
    return lines.join('\n');
  }

  function toJsonCaseBundle(analysis, options) {
    const sha256 = (options && options.sha256) || '';
    const shouldDefang = Boolean(options && options.defang);
    const fmt = (v) => (shouldDefang ? defang(v) : v);
    const ips = (analysis.iocs && analysis.iocs.ips || []).map((x) => ({
      value: fmt(x.value),
      count: x.count,
      classification: classifyIp(x.value)
    }));
    return JSON.stringify({
      schemaVersion: '3.0',
      generator: 'AuditVane Client-Side DFIR Engine v3.0',
      generatedAt: new Date().toISOString(),
      sha256: sha256,
      defanged: shouldDefang,
      executiveBrief: analysis.executiveBrief || null,
      summary: analysis.summary,
      actorRiskProfiles: analysis.actorRiskProfiles || [],
      attackChains: analysis.attackChains || [],
      sessionPivots: analysis.sessionPivots || [],
      mitreCoverage: analysis.mitreCoverage || [],
      timelineMoments: analysis.timelineMoments || [],
      iocs: {
        ips: ips,
        actors: (analysis.iocs && analysis.iocs.actors) || [],
        userAgents: (analysis.iocs && analysis.iocs.userAgents) || [],
        apps: (analysis.iocs && analysis.iocs.apps) || [],
        urls: ((analysis.iocs && analysis.iocs.urls) || []).map(fmt),
        suspiciousTargets: ((analysis.iocs && analysis.iocs.suspiciousTargets) || []).map(fmt),
        schemas: (analysis.iocs && analysis.iocs.schemas) || []
      },
      findings: (analysis.findings || []).map((f) => ({
        id: f.rule.id,
        pack: f.rule.pack,
        severity: f.rule.severity,
        mitre: f.rule.mitre,
        tactic: f.rule.tactic,
        title: f.rule.title,
        count: f.count,
        description: f.rule.description,
        falsePositives: f.rule.fpNote,
        remediation: f.rule.remediation,
        kql: f.rule.kql,
        guideUrl: 'https://www.auditvane.org/guides/' + f.rule.guide + '/'
      }))
    }, null, 2);
  }

  function yamlStr(val) {
    return JSON.stringify(String(val === null || val === undefined ? '' : val));
  }

  function toSigmaYaml(analysis) {
    const dateStr = new Date().toISOString().slice(0, 10).replace(/-/g, '/');
    const docs = (analysis.findings || []).map((f) => {
      const r = f.rule;
      const level = r.severity === 'critical' ? 'critical' : (r.severity === 'high' ? 'high' : (r.severity === 'medium' ? 'medium' : 'informational'));
      const tacticTag = 'attack.' + r.tactic.toLowerCase().replace(/\s+/g, '_');
      const techTags = (r.mitre.match(/T\d{4}(?:\.\d{3})?/g) || []).map((t) => 'attack.' + t.toLowerCase());
      return [
        'title: ' + yamlStr('AuditVane ' + r.id + ': ' + r.title),
        'id: ' + yamlStr('auditvane-' + r.id.toLowerCase()),
        'status: experimental',
        'description: ' + yamlStr(r.description),
        'references:',
        '  - ' + yamlStr('https://www.auditvane.org/guides/' + r.guide + '/'),
        'author: AuditVane Security Research',
        'date: ' + dateStr,
        'tags:',
        '  - ' + tacticTag,
        ...techTags.map((t) => '  - ' + t),
        'logsource:',
        '  product: m365',
        '  service: ' + yamlStr(r.sources[0]),
        'detection:',
        '  note: ' + yamlStr(r.kql),
        '  condition: selection',
        'falsepositives:',
        '  - ' + yamlStr(r.fpNote),
        'level: ' + level
      ].join('\n');
    });
    if (docs.length === 0) {
      return '# AuditVane Sigma YAML Export — No triggered rules in current dataset.\n';
    }
    return docs.join('\n---\n') + '\n';
  }

  function stixId(type, seed) {
    let h = 2166136261;
    const s = type + ':' + seed;
    for (let i = 0; i < s.length; i++) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    const hex = (h >>> 0).toString(16).padStart(8, '0');
    const hex2 = ((h * 2654435761) >>> 0).toString(16).padStart(8, '0');
    return type + '--' + hex + '-' + hex2.slice(0, 4) + '-4' + hex.slice(0, 3) + '-a' + hex2.slice(4, 7) + '-' + hex + hex2.slice(0, 4);
  }

  function toStixBundle(analysis, options) {
    const now = new Date().toISOString();
    const sha256 = (options && options.sha256) || '';
    const producerId = 'identity--9a0c7f5e-4e1a-4b11-8c33-a0d170a9e001';
    const objects = [
      {
        type: 'identity',
        spec_version: '2.1',
        id: producerId,
        created: now,
        modified: now,
        name: 'AuditVane Security Research',
        identity_class: 'system',
        description: sha256 ? ('Client-side DFIR export (SHA-256: ' + sha256 + ')') : 'Client-side DFIR export'
      }
    ];
    const indicatorIds = [];
    const techMap = new Map();
    const ips = (analysis.iocs && analysis.iocs.ips) || [];
    ips.slice(0, 100).forEach((entry) => {
      if (PRIVATE_IP_RE.test(entry.value)) return;
      const isV6 = entry.value.indexOf(':') !== -1;
      const pattern = isV6
        ? "[ipv6-addr:value = '" + entry.value.replace(/'/g, '') + "']"
        : "[ipv4-addr:value = '" + entry.value.replace(/'/g, '') + "']";
      const indId = stixId('indicator', 'ip:' + entry.value);
      indicatorIds.push(indId);
      objects.push({
        type: 'indicator',
        spec_version: '2.1',
        id: indId,
        created: now,
        modified: now,
        created_by_ref: producerId,
        name: 'Observed Client IP: ' + entry.value,
        description: 'Extracted from ' + entry.count + ' M365/Entra/XDR event(s) (' + classifyIp(entry.value) + ')',
        indicator_types: ['malicious-activity'],
        pattern: pattern,
        pattern_type: 'stix',
        valid_from: (analysis.summary && analysis.summary.timeStart) || now
      });
    });
    const urls = (analysis.iocs && analysis.iocs.urls) || [];
    urls.slice(0, 100).forEach((u) => {
      const indId = stixId('indicator', 'url:' + u);
      indicatorIds.push(indId);
      objects.push({
        type: 'indicator',
        spec_version: '2.1',
        id: indId,
        created: now,
        modified: now,
        created_by_ref: producerId,
        name: 'Observed URL IOC',
        indicator_types: ['malicious-activity'],
        pattern: "[url:value = '" + u.replace(/\\/g, '\\\\').replace(/'/g, "\\'") + "']",
        pattern_type: 'stix',
        valid_from: (analysis.summary && analysis.summary.timeStart) || now
      });
    });

    const apIds = [];
    (analysis.findings || []).forEach((f) => {
      const techs = (f.rule.mitre && f.rule.mitre.match(/T\d{4}(?:\.\d{3})?/g)) || [];
      techs.forEach((tid) => {
        if (techMap.has(tid)) return;
        const apId = stixId('attack-pattern', tid);
        techMap.set(tid, apId);
        apIds.push(apId);
        objects.push({
          type: 'attack-pattern',
          spec_version: '2.1',
          id: apId,
          created: now,
          modified: now,
          created_by_ref: producerId,
          name: tid + ' (' + f.rule.tactic + ')',
          description: f.rule.title,
          external_references: [{ source_name: 'mitre-attack', external_id: tid, url: 'https://attack.mitre.org/techniques/' + tid.replace('.', '/') + '/' }]
        });
      });
    });

    const relIds = [];
    const primaryAp = apIds.slice(0, 10);
    indicatorIds.slice(0, 30).forEach((indId) => {
      primaryAp.forEach((apId) => {
        const rid = stixId('relationship', indId + '->' + apId);
        relIds.push(rid);
        objects.push({
          type: 'relationship',
          spec_version: '2.1',
          id: rid,
          created: now,
          modified: now,
          created_by_ref: producerId,
          relationship_type: 'indicates',
          source_ref: indId,
          target_ref: apId
        });
      });
    });

    const brief = analysis.executiveBrief || {};
    objects.push({
      type: 'report',
      spec_version: '2.1',
      id: stixId('report', (sha256 || now) + ':case'),
      created: now,
      modified: now,
      created_by_ref: producerId,
      name: 'AuditVane DFIR Incident Bundle — ' + (brief.verdict || 'Triage Summary'),
      description: 'Events: ' + ((analysis.summary && analysis.summary.totalEvents) || 0) + ' | Rules Fired: ' + ((analysis.summary && analysis.summary.rulesTriggered) || 0) + '/' + DETECTION_RULES.length + (sha256 ? ' | SHA-256: ' + sha256 : ''),
      report_types: ['threat-report', 'incident'],
      published: now,
      object_refs: [producerId].concat(indicatorIds, apIds, relIds)
    });

    return JSON.stringify({
      type: 'bundle',
      id: stixId('bundle', sha256 || now),
      objects: objects
    }, null, 2);
  }

  function escHtml(s) {
    return String(s === null || s === undefined ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function toHtmlReport(analysis, options) {
    const s = analysis.summary;
    const b = analysis.executiveBrief || { verdict: 'TRIAGE SUMMARY', confidence: 'N/A', recommendedActions: [] };
    const shouldDefang = Boolean(options && options.defang);
    const sha256 = (options && options.sha256) || '';
    const fmt = (v) => (shouldDefang ? defang(v) : v);
    const vColor = b.verdict.indexOf('CRITICAL') !== -1 ? '#dc2626' : (b.verdict.indexOf('HIGH') !== -1 ? '#b45309' : (b.verdict.indexOf('MODERATE') !== -1 ? '#0369a1' : '#0f766e'));

    const actorRows = (analysis.actorRiskProfiles || []).slice(0, 20).map((p) =>
      '<tr><td><code>' + escHtml(p.actor) + '</code></td><td><strong>' + p.riskScore + '/100</strong></td><td>' + escHtml(p.tier.toUpperCase()) + '</td><td>' + p.rulesFired.length + '</td><td>' + escHtml(p.stages.join(' -> ') || 'N/A') + '</td><td>' + p.ipCount + '</td><td>' + p.durationMinutes + 'm</td></tr>'
    ).join('');

    const findingCards = (analysis.findings || []).map((f) =>
      '<div class="card"><h3><span class="badge ' + escHtml(f.rule.severity) + '">' + escHtml(f.rule.severity.toUpperCase()) + '</span> ' + escHtml(f.rule.id) + ': ' + escHtml(f.rule.title) + ' <small>(' + f.count + ' hit' + (f.count === 1 ? '' : 's') + ')</small></h3>' +
      '<p><strong>MITRE:</strong> ' + escHtml(f.rule.mitre) + ' (' + escHtml(f.rule.tactic) + ') &middot; <strong>Pack:</strong> ' + escHtml(f.rule.pack) + '</p>' +
      '<p>' + escHtml(f.rule.description) + '</p>' +
      '<p><strong>False Positives:</strong> ' + escHtml(f.rule.fpNote) + '</p>' +
      '<p><strong>Remediation:</strong> ' + escHtml(f.rule.remediation) + '</p>' +
      '<pre><code>' + escHtml(f.rule.kql) + '</code></pre></div>'
    ).join('');

    const actionsHtml = (b.recommendedActions || []).map((a) => '<li>' + escHtml(a) + '</li>').join('');
    const ipRows = ((analysis.iocs && analysis.iocs.ips) || []).slice(0, 30).map((ip) =>
      '<tr><td><code>' + escHtml(fmt(ip.value)) + '</code></td><td>' + ip.count + '</td><td>' + escHtml(classifyIp(ip.value)) + '</td></tr>'
    ).join('');

    return '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>AuditVane Executive Incident Report</title><style>' +
      'body{font-family:-apple-system,Segoe UI,Roboto,sans-serif;margin:0;padding:32px;background:#f8fafc;color:#0f172a;line-height:1.5}' +
      '.wrap{max-width:1040px;margin:0 auto;background:#fff;border:1px solid #e2e8f0;border-radius:16px;padding:32px 36px;box-shadow:0 8px 24px rgba(15,23,42,.06)}' +
      'h1{margin:0 0 6px;font-size:26px;color:#0b1120}h2{margin:26px 0 10px;font-size:18px;border-bottom:1px solid #e2e8f0;padding-bottom:6px;color:#0b1120}' +
      '.verdict{display:flex;justify-content:space-between;align-items:center;padding:16px 20px;border-radius:12px;background:#f8fafc;border-left:5px solid ' + vColor + ';margin:16px 0 20px}' +
      '.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:16px 0}.kpi{padding:12px 14px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:10px}' +
      '.kpi b{display:block;font-size:22px;color:#0b1120}.kpi span{font-size:12px;color:#64748b}' +
      'table{width:100%;border-collapse:collapse;font-size:13px;margin:8px 0}th,td{padding:8px 10px;border-bottom:1px solid #e2e8f0;text-align:left;vertical-align:top}th{background:#f1f5f9;font-size:11px;text-transform:uppercase;color:#475569}' +
      '.card{border:1px solid #e2e8f0;border-radius:10px;padding:14px 16px;margin:10px 0;page-break-inside:avoid}.card h3{margin:0 0 6px;font-size:15px}.card p{margin:4px 0;font-size:13px}' +
      '.badge{padding:2px 7px;border-radius:4px;font:700 11px monospace;color:#fff;margin-right:6px}.badge.critical{background:#dc2626}.badge.high{background:#d97706}.badge.medium{background:#0284c7}.badge.hunting{background:#0f766e}' +
      'pre{background:#0b1120;color:#e2e8f0;padding:10px 12px;border-radius:8px;overflow:auto;font-size:12px}code{font-family:ui-monospace,Consolas,monospace}' +
      '@media print{body{background:#fff;padding:0}.wrap{box-shadow:none;border:none;padding:0}}' +
      '</style></head><body><div class="wrap">' +
      '<div style="font:700 12px monospace;color:#0369a1;letter-spacing:.06em;">AUDITVANE V3.0 &middot; ZERO-UPLOAD DFIR REPORT</div>' +
      '<h1>M365, Entra ID, Defender XDR &amp; Graph Incident Report</h1>' +
      '<p style="color:#64748b;font-size:13px;margin:4px 0;">Generated: ' + escHtml(new Date().toISOString()) + (sha256 ? ' &middot; Evidence SHA-256: <code>' + escHtml(sha256) + '</code>' : '') + '</p>' +
      '<div class="verdict"><div><div style="font-size:11px;text-transform:uppercase;color:#64748b;font-weight:700;">Executive Verdict</div><div style="font-size:19px;font-weight:800;color:' + vColor + ';">' + escHtml(b.verdict) + '</div></div><div style="text-align:right;"><div style="font-size:11px;color:#64748b;">Confidence</div><strong>' + escHtml(b.confidence) + '</strong></div></div>' +
      '<div class="kpis"><div class="kpi"><b>' + s.totalEvents + '</b><span>Events Parsed (' + s.flattenedKeys + ' keys)</span></div><div class="kpi"><b>' + s.rulesTriggered + '/' + DETECTION_RULES.length + '</b><span>Detection Rules Fired</span></div><div class="kpi"><b>' + (s.maxRiskScore || 0) + '/100</b><span>Peak Actor Risk Score</span></div><div class="kpi"><b>' + (s.attackChainsDetected || 0) + '</b><span>Multi-Stage Kill Chains</span></div></div>' +
      '<h2>Immediate Containment Checklist</h2><ol>' + actionsHtml + '</ol>' +
      (actorRows ? '<h2>Risk-Scored Actors</h2><table><thead><tr><th>Actor</th><th>Score</th><th>Tier</th><th>Rules</th><th>Kill-Chain Stages</th><th>IPs</th><th>Span</th></tr></thead><tbody>' + actorRows + '</tbody></table>' : '') +
      '<h2>Detection Findings (' + (analysis.findings || []).length + ')</h2>' + (findingCards || '<p>No detection rules triggered.</p>') +
      (ipRows ? '<h2>Observed Source IP IOCs</h2><table><thead><tr><th>IP Address</th><th>Events</th><th>Classification</th></tr></thead><tbody>' + ipRows + '</tbody></table>' : '') +
      '<p style="margin-top:28px;font-size:12px;color:#64748b;border-top:1px solid #e2e8f0;padding-top:12px;">Generated 100% locally in browser memory by AuditVane (https://www.auditvane.org/) &middot; 0 bytes uploaded.</p>' +
      '</div></body></html>';
  }

  function toMarkdownReport(analysis, options) {
    const s = analysis.summary;
    const shouldDefang = Boolean(options && options.defang);
    const sha256 = (options && options.sha256) || '';
    const fmt = (v) => (shouldDefang ? defang(v) : v);

    const brief = analysis.executiveBrief || {};
    const lines = [
      '# AuditVane v3.0 M365, Entra ID, Defender XDR & Graph Incident Report',
      '',
      '- **Executive Verdict:** **' + (brief.verdict || 'N/A') + '** (Confidence: ' + (brief.confidence || 'N/A') + ')',
      '- **Generated:** ' + new Date().toISOString() + ' (100% Client-Side · 0 Bytes Log Egress)',
      ...(sha256 ? ['- **Evidence SHA-256:** `' + sha256 + '`'] : []),
      '- **Events Parsed:** ' + s.totalEvents + ' (' + s.flattenedKeys + ' flattened fields)',
      '- **Schemas:** ' + analysis.iocs.schemas.map((x) => x.value + ' (' + x.count + ')').join(', '),
      '- **Time Range (UTC):** ' + (s.timeStart || 'N/A') + ' -> ' + (s.timeEnd || 'N/A'),
      '- **Actors / UPNs:** ' + s.uniqueActors + ' | **Unique IPs:** ' + s.uniqueIps + ' | **Peak Risk Score:** ' + (s.maxRiskScore || 0) + '/100',
      '- **Triggered Rules:** ' + s.rulesTriggered + ' / ' + DETECTION_RULES.length + ' (' + s.criticalEvents + ' critical, ' + s.highEvents + ' high, ' + s.mediumEvents + ' medium, ' + s.huntingEvents + ' hunting)',
      '- **Attack Chains:** ' + (s.attackChainsDetected || 0) + ' | **Session Pivots:** ' + (s.sessionPivotsDetected || 0),
      ''
    ];

    if (brief.recommendedActions && brief.recommendedActions.length > 0) {
      lines.push('## Immediate Containment Checklist');
      brief.recommendedActions.forEach((act) => lines.push('- [ ] ' + act));
      lines.push('');
    }

    if (analysis.actorRiskProfiles && analysis.actorRiskProfiles.length > 0) {
      lines.push('## Top Risk-Scored Actors');
      lines.push('| Actor | Risk Score | Tier | Rules Fired | Kill-Chain Stages | IPs | Duration |');
      lines.push('| :--- | :---: | :---: | :---: | :--- | :---: | :---: |');
      analysis.actorRiskProfiles.slice(0, 15).forEach((p) => {
        lines.push('| `' + p.actor + '` | **' + p.riskScore + '/100** | ' + p.tier.toUpperCase() + ' | ' + p.rulesFired.length + ' | ' + (p.stages.join(' -> ') || 'N/A') + ' | ' + p.ipCount + ' | ' + p.durationMinutes + 'm |');
      });
      lines.push('');
    }

    if (analysis.attackChains && analysis.attackChains.length > 0) {
      lines.push('## Multi-Stage Attack Chains');
      analysis.attackChains.forEach((c) => {
        lines.push('- **`' + c.actor + '`** (Risk ' + c.riskScore + '/100): ' + c.stages.join(' → ') + (c.chainRules.length ? (' · Chain Rules: `' + c.chainRules.join(', ') + '`') : ''));
      });
      lines.push('');
    }

    lines.push('## Detection Findings');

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
    analysis.iocs.ips.slice(0, 30).forEach((ip) => lines.push('- `' + fmt(ip.value) + '` (' + ip.count + ' events · ' + classifyIp(ip.value) + ')'));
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
    classifyIp: classifyIp,
    defang: defang,
    parseCsv: parseCsv,
    flattenObject: flattenObject,
    analyzeLogs: analyzeLogs,
    toFlattenedCsv: toFlattenedCsv,
    toJsonCaseBundle: toJsonCaseBundle,
    toKqlPack: toKqlPack,
    toSplunkPack: toSplunkPack,
    toSigmaYaml: toSigmaYaml,
    toStixBundle: toStixBundle,
    toMarkdownReport: toMarkdownReport,
    toHtmlReport: toHtmlReport
  };
}));

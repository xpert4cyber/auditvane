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
    50126: 'Invalid username or password',
    50074: 'Strong authentication (MFA) required',
    50076: 'MFA required due to location/risk policy',
    50079: 'User required to register security info',
    50053: 'Account locked (Smart Lockout)',
    50057: 'User account disabled',
    50140: 'Keep me signed in interrupt',
    53003: 'Blocked by Conditional Access',
    530032: 'Blocked by Conditional Access security policy',
    700082: 'Refresh token expired due to inactivity',
    70043: 'Token failed Conditional Access sign-in frequency'
  };

  const SEVERITY_RANK = { critical: 3, high: 2, medium: 1, clean: 0 };

  const DETECTION_RULES = [
    {
      id: 'AV-001',
      title: 'Stealth or Forwarding Inbox Rule',
      severity: 'critical',
      mitre: 'T1114.003 · Email Forwarding Rule',
      description: 'Inbox rule created or modified with stealth hiding (DeleteMessage, MarkAsRead, MoveToFolder to RSS Feeds/Conversation History/Deleted Items) or external forwarding.',
      remediation: 'Run Get-InboxRule -Mailbox <UPN> -IncludeHidden, remove malicious rules, revoke refresh tokens (Revoke-MgUserSignInSession), and inspect messages sent/deleted.',
      kql: 'OfficeActivity | where Operation in ("New-InboxRule","Set-InboxRule","UpdateInboxRules") | project TimeGenerated, UserId, ClientIP, Parameters'
    },
    {
      id: 'AV-002',
      title: 'Legacy Auth Protocol Sign-In (IMAP / POP3 / SMTP)',
      severity: 'critical',
      mitre: 'T1078.004 · Valid Accounts: Cloud Accounts',
      description: 'Sign-in or mailbox access using legacy protocols (IMAP4, POP3, Authenticated SMTP, Exchange ActiveSync) that bypass modern interactive MFA.',
      remediation: 'Disable legacy authentication protocols via Conditional Access and Set-CASMailbox, then reset credentials for affected accounts.',
      kql: 'SigninLogs | where ClientAppUsed in ("IMAP4","POP3","SMTP","Authenticated SMTP","Exchange ActiveSync","Other clients")'
    },
    {
      id: 'AV-003',
      title: 'Programmatic or Phishing-Kit User-Agent',
      severity: 'critical',
      mitre: 'T1550.001 · Application Access Token',
      description: 'Traffic or sign-in using scripted/tooling user-agents (python-requests, axios, curl, Go-http-client, Boto3, PostmanRuntime, legacy Edge/18 spoofs) common in AiTM replay and automated BEC.',
      remediation: 'Treat matching sessions as automated token replay or post-compromise scripting. Revoke all active sessions and pivot on the source IP/ASN.',
      kql: 'SigninLogs | where UserAgent has_any ("python","axios","curl","go-http","node-fetch","postman","powershell")'
    },
    {
      id: 'AV-004',
      title: 'Unauthorized MFA or Security Info Change',
      severity: 'critical',
      mitre: 'T1098.005 · Device Registration / MFA Persistence',
      description: 'User or admin registered, updated, or deleted MFA/authentication methods in Entra ID.',
      remediation: 'Audit newly registered phone numbers, FIDO2 keys, or Authenticator apps in Entra ID and delete attacker-controlled methods immediately.',
      kql: 'AuditLogs | where OperationName has_any ("security info","StrongAuthentication")'
    },
    {
      id: 'AV-005',
      title: 'Illicit OAuth Consent or App Role Grant',
      severity: 'high',
      mitre: 'T1528 · Steal Application Access Token',
      description: 'OAuth application consent, AppRoleAssignment, or service principal credential added—frequently abused for persistent mailbox/Graph API access without passwords.',
      remediation: 'Review Enterprise Applications > Permissions, revoke suspicious OAuth2PermissionGrants, and restrict user consent to admin-verified apps.',
      kql: 'AuditLogs | where OperationName in ("Consent to application","Add OAuth2PermissionGrant","Add app role assignment to service principal","Add service principal credentials")'
    },
    {
      id: 'AV-006',
      title: 'High-Risk or Conditional Access Anomaly Sign-In',
      severity: 'high',
      mitre: 'T1110 / T1556 · Identity Risk & CA Anomaly',
      description: 'Entra ID Identity Protection flagged medium/high sign-in risk, Conditional Access failed/blocked (53003), or MFA challenge failed (50074/50076).',
      remediation: 'Verify whether the user initiated the sign-in; check riskReason and appliedConditionalAccessPolicies for token replay indicators.',
      kql: 'SigninLogs | where RiskLevelDuringSignIn in ("high","medium") or ConditionalAccessStatus == "failure"'
    },
    {
      id: 'AV-007',
      title: 'Mailbox Reconnaissance (Search / MailItemsAccessed)',
      severity: 'high',
      mitre: 'T1114.002 · Remote Email Collection',
      description: 'High-signal mailbox search queries (invoice, wire, bank, password, MFA, ACH) or anomalous MailItemsAccessed bind/sync telemetry.',
      remediation: 'Inspect Folders/MessageBind items accessed during the attacker window to determine whether sensitive financial threads or credentials were exposed.',
      kql: 'OfficeActivity | where Operation in ("MailItemsAccessed","SearchQueryInitiatedExchange","SearchQueryInitiatedSharePoint")'
    },
    {
      id: 'AV-008',
      title: 'Mailbox / Transport External Forwarding Change',
      severity: 'high',
      mitre: 'T1114.003 · Email Forwarding Rule',
      description: 'Tenant transport rule or mailbox-level ForwardingSmtpAddress modified to copy or divert messages externally.',
      remediation: 'Run Get-TransportRule and Get-Mailbox | Where {$_.ForwardingSmtpAddress -ne $null} to strip unauthorized forwarding.',
      kql: 'OfficeActivity | where Operation in ("New-TransportRule","Set-TransportRule","Set-Mailbox","Set-HostedOutboundSpamFilterPolicy")'
    },
    {
      id: 'AV-009',
      title: 'Multi-Country / Rapid IP Hopping Geo-Velocity',
      severity: 'high',
      mitre: 'T1078 · Valid Accounts Across Dispersed Infra',
      description: 'Same user account observed operating across 2+ distinct countries or 3+ distinct external IP addresses within the loaded incident log window.',
      remediation: 'Compare residential proxy / hosting ASNs against known corporate egress IPs; confirm impossible-travel sequences with the user out-of-band.',
      kql: 'SigninLogs | summarize Countries=make_set(LocationDetails.countryOrRegion), IPs=dcount(IPAddress) by UserPrincipalName | where IPs >= 3'
    },
    {
      id: 'AV-010',
      title: 'SharePoint / OneDrive Exfiltration or Anonymous Link',
      severity: 'high',
      mitre: 'T1530 / T1567 · Cloud Storage Exfiltration',
      description: 'Anonymous/company-wide sharing links created or burst of FileDownloaded / FileSyncDownloadedFull operations by a single actor.',
      remediation: 'Revoke anonymous sharing links on the affected site/folder and audit downloaded files for IP/PII/credential exposure.',
      kql: 'OfficeActivity | where Operation in ("AnonymousLinkCreated","SharingSet","FileDownloaded","FileSyncDownloadedFull")'
    },
    {
      id: 'AV-011',
      title: 'Privileged Role Escalation or Password Reset',
      severity: 'critical',
      mitre: 'T1098.003 · Additional Cloud Roles',
      description: 'Directory role membership added, PIM role activated/updated, or administrative password reset performed.',
      remediation: 'Confirm change ticket authorization; inspect actor session tokens and revert unauthorized Global/Exchange/Privileged Role Admin grants.',
      kql: 'AuditLogs | where OperationName has_any ("Add member to role","Add eligible member to role","Reset user password")'
    },
    {
      id: 'AV-012',
      title: 'Audit Logging or eDiscovery Tampering',
      severity: 'high',
      mitre: 'T1562.008 · Impair Defenses: Disable Cloud Logs',
      description: 'Attempt to alter AdminAuditLogConfig, remove mailbox searches, run HardDelete purges, or run unauthorized ComplianceSearch actions.',
      remediation: 'Immediately verify UnifiedAuditLogIngestionEnabled is True and review Compliance Center audit jobs.',
      kql: 'OfficeActivity | where Operation in ("Set-AdminAuditLogConfig","Remove-MailboxSearch","New-ComplianceSearchAction","HardDelete")'
    }
  ];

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
      // Collapse Name/Value pairs used heavily in Purview AuditData (Parameters, ExtendedProperties, OperationProperties)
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

    const isEntraSignIn = Boolean(flat.userPrincipalName || flat.ipAddress || flat.conditionalAccessStatus || flat['status.errorCode'] !== undefined);
    const isEntraAudit = Boolean(flat.activityDisplayName || flat['initiatedBy.user.userPrincipalName'] || flat['initiatedBy.app.displayName']);

    let sourceType = 'Purview UAL';
    if (isEntraSignIn && !parsedAuditData && !flat.Operation) {
      sourceType = 'Entra Sign-In';
    } else if (isEntraAudit && !parsedAuditData && !flat.Operation) {
      sourceType = 'Entra Audit';
    }

    const timestamp = pickFirst(flat, [
      'AuditData.CreationTime',
      'CreationTime',
      'CreationDate',
      'createdDateTime',
      'activityDateTime',
      'TimeGenerated'
    ]);

    const actor = pickFirst(flat, [
      'AuditData.UserId',
      'UserId',
      'UserIds',
      'userPrincipalName',
      'initiatedBy.user.userPrincipalName',
      'initiatedBy.app.displayName',
      'AuditData.Actor[0].ID',
      'AuditData.MailboxOwnerUPN'
    ]) || 'Unknown';

    const operation = pickFirst(flat, [
      'AuditData.Operation',
      'Operation',
      'Operations',
      'activityDisplayName',
      'appDisplayName'
    ]) || (sourceType === 'Entra Sign-In' ? 'UserSignIn' : 'UnknownOperation');

    const rawIp = pickFirst(flat, [
      'AuditData.ClientIP',
      'AuditData.ClientIPAddress',
      'AuditData.ActorIpAddress',
      'ClientIP',
      'ipAddress',
      'initiatedBy.user.ipAddress'
    ]);
    const clientIp = cleanIp(rawIp);

    const userAgent = pickFirst(flat, [
      'AuditData.ExtendedProperties.UserAgent',
      'AuditData.UserAgent',
      'AuditData.ClientInfoString',
      'userAgent',
      'AuditData.DeviceProperties.BrowserType'
    ]);

    const clientApp = pickFirst(flat, [
      'clientAppUsed',
      'AuditData.ClientAppId',
      'AuditData.AppAccessContext.ClientAppId',
      'appDisplayName',
      'AuditData.ApplicationDisplayName'
    ]);

    const workloadRaw = pickFirst(flat, [
      'AuditData.Workload',
      'Workload',
      'category',
      'resourceDisplayName'
    ]);
    const recTypeNum = Number(pickFirst(flat, ['AuditData.RecordType', 'RecordType']));
    const workload = workloadRaw || RECORD_TYPES[recTypeNum] || sourceType;

    const country = pickFirst(flat, [
      'location.countryOrRegion',
      'AuditData.Location.CountryOrRegion',
      'AuditData.ClientRegion'
    ]);
    const city = pickFirst(flat, [
      'location.city',
      'AuditData.Location.City'
    ]);

    const errCodeRaw = flat['status.errorCode'];
    const errCode = errCodeRaw !== undefined && errCodeRaw !== '' ? Number(errCodeRaw) : null;
    const resultStatus = pickFirst(flat, [
      'AuditData.ResultStatus',
      'ResultStatus',
      'result',
      'conditionalAccessStatus'
    ]) || (errCode !== null ? (errCode === 0 ? 'Success' : ('Error ' + errCode + (ENTRA_ERROR_CODES[errCode] ? ' (' + ENTRA_ERROR_CODES[errCode] + ')' : ''))) : 'Logged');

    const target = pickFirst(flat, [
      'AuditData.ObjectId',
      'AuditData.SourceFileName',
      'AuditData.Parameters.Name',
      'AuditData.Parameters.MoveToFolder',
      'AuditData.Parameters.ForwardTo',
      'AuditData.Parameters.ForwardingSmtpAddress',
      'AuditData.Target[0].ID',
      'targetResources[0].displayName',
      'targetResources[0].userPrincipalName',
      'resourceDisplayName',
      'AuditData.MailboxOwnerUPN'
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
      flat: flat,
      raw: rawRecord,
      parsedAuditData: parsedAuditData,
      searchBlob: searchBlob,
      detections: [],
      maxSeverity: 'clean'
    };
  }

  function evaluateRules(records) {
    const actorCountries = new Map();
    const actorIps = new Map();
    const actorDownloads = new Map();

    for (let i = 0; i < records.length; i++) {
      const rec = records[i];
      const actorKey = rec.actor.toLowerCase();
      if (actorKey && actorKey !== 'unknown') {
        if (rec.country) {
          if (!actorCountries.has(actorKey)) actorCountries.set(actorKey, new Set());
          actorCountries.get(actorKey).add(rec.country.toUpperCase());
        }
        if (rec.clientIp && !/^(127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.|::1$)/.test(rec.clientIp)) {
          if (!actorIps.has(actorKey)) actorIps.set(actorKey, new Set());
          actorIps.get(actorKey).add(rec.clientIp);
        }
        if (/^(filedownloaded|filesyncdownloadedfull)$/i.test(rec.operation)) {
          actorDownloads.set(actorKey, (actorDownloads.get(actorKey) || 0) + 1);
        }
      }
    }

    const ruleHits = {};
    for (let i = 0; i < DETECTION_RULES.length; i++) {
      ruleHits[DETECTION_RULES[i].id] = { rule: DETECTION_RULES[i], matchedIndexes: [] };
    }

    for (let i = 0; i < records.length; i++) {
      const rec = records[i];
      const op = rec.operation.toLowerCase();
      const ua = rec.userAgent.toLowerCase();
      const app = rec.clientApp.toLowerCase();
      const blob = rec.searchBlob;
      const actorKey = rec.actor.toLowerCase();
      const hits = [];

      // AV-001: Stealth or forwarding InboxRule
      if (
        (op.indexOf('inboxrule') !== -1 || op === 'updateinboxrules') &&
        /(deletemessage|markasread|movetofolder|forwardto|redirectto|forwardasattachmentto|rss|conversation history|deleted items|junk)/i.test(blob)
      ) {
        hits.push('AV-001');
      }

      // AV-002: Legacy auth
      if (/^(imap4|pop3|smtp|authenticated smtp|exchange activesync|other clients)$/.test(app) || /(imap|pop3|smtpauth|legacyauth)/i.test(ua)) {
        hits.push('AV-002');
      }

      // AV-003: Suspicious programmatic user-agent
      if (/(python-requests|python\/|axios\/|node-fetch|go-http-client|curl\/|boto3|postmanruntime|powershell|edge\/18\.|msie )/i.test(ua)) {
        hits.push('AV-003');
      }

      // AV-004: MFA / Security Info registration or deletion
      if (/(user registered security info|admin registered security info|user deleted security info|register security info|strongauthenticationmethod|authentication method)/i.test(op + ' ' + blob)) {
        hits.push('AV-004');
      }

      // AV-005: Illicit OAuth consent or SP credential grant
      if (/(consent to application|add oauth2permissiongrant|add app role assignment|add service principal credentials|add application|consent|app role assignment)/i.test(op)) {
        hits.push('AV-005');
      }

      // AV-006: High risk or Conditional Access failure / Entra auth challenges
      const riskLevel = (rec.flat.riskLevelDuringSignIn || rec.flat.riskLevelAggregated || '').toLowerCase();
      const caStatus = (rec.flat.conditionalAccessStatus || '').toLowerCase();
      if (
        riskLevel === 'high' ||
        riskLevel === 'medium' ||
        caStatus === 'failure' ||
        rec.errorCode === 53003 ||
        rec.errorCode === 50074 ||
        rec.errorCode === 50076 ||
        rec.errorCode === 50126
      ) {
        hits.push('AV-006');
      }

      // AV-007: Mailbox search / MailItemsAccessed recon
      if (
        op === 'mailitemsaccessed' ||
        (op.indexOf('searchqueryinitiated') !== -1 && /(wire|invoice|bank|ach|iban|routing|password|credential|mfa|payroll|payment)/i.test(blob))
      ) {
        hits.push('AV-007');
      }

      // AV-008: Transport rule / forwarding mailbox
      if (
        op === 'new-transportrule' ||
        op === 'set-transportrule' ||
        op === 'set-hostedoutboundspamfilterpolicy' ||
        (op === 'set-mailbox' && /(forwardingsmtpaddress|forwardingaddress|deliverto)/i.test(blob))
      ) {
        hits.push('AV-008');
      }

      // AV-009: Multi-country or 3+ IPs per actor
      const countriesSet = actorCountries.get(actorKey);
      const ipsSet = actorIps.get(actorKey);
      if ((countriesSet && countriesSet.size >= 2) || (ipsSet && ipsSet.size >= 3)) {
        hits.push('AV-009');
      }

      // AV-010: SharePoint/OneDrive exfiltration or anonymous links
      if (
        /(anonymouslinkcreated|companylinkcreated|addedtosecurelink|sharingset)/i.test(op) ||
        (/^(filedownloaded|filesyncdownloadedfull)$/i.test(op) && (actorDownloads.get(actorKey) || 0) >= 3)
      ) {
        hits.push('AV-010');
      }

      // AV-011: Privileged role escalation or password reset
      if (/(add member to role|add eligible member to role|update role setting|reset user password|disable strongauth)/i.test(op)) {
        hits.push('AV-011');
      }

      // AV-012: Audit / eDiscovery tampering
      if (/(set-adminauditlogconfig|remove-mailboxsearch|new-compliancesearchaction|harddelete)/i.test(op)) {
        hits.push('AV-012');
      }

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
      .sort((a, b) => SEVERITY_RANK[b.rule.severity] - SEVERITY_RANK[a.rule.severity] || b.count - a.count);

    return activeFindings;
  }

  function extractRawRecords(inputText) {
    const trimmed = String(inputText || '').trim();
    if (!trimmed) return [];

    // Try standard JSON object/array first
    if (trimmed[0] === '{' || trimmed[0] === '[') {
      try {
        const parsed = JSON.parse(trimmed);
        if (Array.isArray(parsed)) return parsed;
        if (parsed && Array.isArray(parsed.value)) return parsed.value;
        if (parsed && Array.isArray(parsed.Records)) return parsed.Records;
        if (parsed && typeof parsed === 'object') return [parsed];
      } catch (_) {
        // Fallback to JSONL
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
    const flatKeys = new Set();

    for (let i = 0; i < records.length; i++) {
      const rec = records[i];
      Object.keys(rec.flat).forEach((k) => flatKeys.add(k));
      if (rec.clientIp) ips.set(rec.clientIp, (ips.get(rec.clientIp) || 0) + 1);
      if (rec.actor && rec.actor !== 'Unknown') actors.set(rec.actor, (actors.get(rec.actor) || 0) + 1);
      if (rec.userAgent) userAgents.set(rec.userAgent, (userAgents.get(rec.userAgent) || 0) + 1);
      if (rec.clientApp) apps.set(rec.clientApp, (apps.get(rec.clientApp) || 0) + 1);
      if (rec.detections.length > 0 && rec.target) suspiciousTargets.add(rec.target);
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
      suspiciousTargets: Array.from(suspiciousTargets)
    };
  }

  function analyzeLogs(input) {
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

    const findings = evaluateRules(records);
    const iocs = extractIocs(records);

    const critCount = records.filter((r) => r.maxSeverity === 'critical').length;
    const highCount = records.filter((r) => r.maxSeverity === 'high').length;
    const validEpochs = records.filter((r) => r.epochMs > 0).map((r) => r.epochMs);
    const minTs = validEpochs.length ? new Date(Math.min.apply(null, validEpochs)).toISOString() : '';
    const maxTs = validEpochs.length ? new Date(Math.max.apply(null, validEpochs)).toISOString() : '';

    return {
      records: records,
      findings: findings,
      iocs: iocs,
      summary: {
        totalEvents: records.length,
        flattenedKeys: iocs.uniqueFlatKeyCount,
        uniqueActors: iocs.actors.length,
        uniqueIps: iocs.ips.length,
        criticalEvents: critCount,
        highEvents: highCount,
        rulesTriggered: findings.length,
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

  function toFlattenedCsv(records) {
    if (!records || records.length === 0) return '';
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
        r.clientIp,
        r.location,
        r.status,
        r.userAgent,
        r.clientApp,
        r.target
      ];
      const dynVals = sortedDyn.map((k) => r.flat[k]);
      lines.push(baseVals.concat(dynVals).map(sanitizeCsvCell).join(','));
    }
    return lines.join('\r\n');
  }

  function toMarkdownReport(analysis) {
    const s = analysis.summary;
    const lines = [
      '# AuditVane M365 & Entra ID Incident Triage Report',
      '',
      '- **Generated:** ' + new Date().toISOString() + ' (100% Client-Side)',
      '- **Events Parsed:** ' + s.totalEvents + ' (' + s.flattenedKeys + ' flattened fields)',
      '- **Time Range (UTC):** ' + (s.timeStart || 'N/A') + ' -> ' + (s.timeEnd || 'N/A'),
      '- **Actors / UPNs:** ' + s.uniqueActors + ' | **Unique IPs:** ' + s.uniqueIps,
      '- **Triggered Rules:** ' + s.rulesTriggered + ' (' + s.criticalEvents + ' critical events, ' + s.highEvents + ' high events)',
      '',
      '## Detection Findings'
    ];

    if (analysis.findings.length === 0) {
      lines.push('No high-risk BEC/AiTM rules triggered on the loaded dataset.');
    } else {
      analysis.findings.forEach((f) => {
        lines.push('### [' + f.rule.severity.toUpperCase() + '] ' + f.rule.id + ': ' + f.rule.title + ' (' + f.count + ' events)');
        lines.push('- **MITRE ATT&CK:** ' + f.rule.mitre);
        lines.push('- **Why it fired:** ' + f.rule.description);
        lines.push('- **Remediation:** ' + f.rule.remediation);
        lines.push('');
      });
    }

    lines.push('## Extracted Indicators of Compromise (IOCs)');
    lines.push('### Source IP Addresses');
    analysis.iocs.ips.slice(0, 25).forEach((ip) => lines.push('- `' + ip.value + '` (' + ip.count + ' events)'));
    lines.push('');
    lines.push('### User / Actor Accounts');
    analysis.iocs.actors.slice(0, 25).forEach((a) => lines.push('- `' + a.value + '` (' + a.count + ' events)'));
    lines.push('');
    lines.push('### Flagged Event Timeline');
    analysis.records.filter((r) => r.detections.length > 0).slice(0, 50).forEach((r) => {
      lines.push('- `' + r.timestamp + '` | **' + r.maxSeverity.toUpperCase() + '** [' + r.detections.join(',') + '] | `' + r.actor + '` | `' + r.operation + '` | IP `' + (r.clientIp || 'N/A') + '` | ' + (r.target || r.status));
    });

    return lines.join('\n');
  }

  return {
    RECORD_TYPES: RECORD_TYPES,
    ENTRA_ERROR_CODES: ENTRA_ERROR_CODES,
    DETECTION_RULES: DETECTION_RULES,
    parseCsv: parseCsv,
    flattenObject: flattenObject,
    analyzeLogs: analyzeLogs,
    toFlattenedCsv: toFlattenedCsv,
    toMarkdownReport: toMarkdownReport
  };
}));

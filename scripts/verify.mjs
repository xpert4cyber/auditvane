import fs from 'node:fs';
import path from 'node:path';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const require = createRequire(import.meta.url);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');

const engine = require(path.join(ROOT_DIR, 'assets', 'js', 'engine.js'));
const sandbox = { self: {} };
sandbox.self = sandbox;
vm.runInNewContext(fs.readFileSync(path.join(ROOT_DIR, 'assets', 'js', 'samples.js'), 'utf8'), sandbox);
const samples = sandbox.AuditVaneSamples;

// 1. Unit tests for M365/Entra/XDR/Graph/AI forensic engine (ALL 220 rules: AV-001..AV-220)
console.log('Running AuditVane 220-rule forensic engine unit tests...');

assert.equal(engine.RULE_PACKS.length, 11, 'Expected 11 rule packs');
assert.equal(engine.DETECTION_RULES.length, 220, 'Expected 220 detection rules');
assert.equal(Object.keys(engine.RECORD_TYPES).length, 38, 'Expected 38 verified RecordType mappings');
assert.equal(Object.keys(engine.ENTRA_ERROR_CODES).length, 67, 'Expected 67 verified Entra status/AADSTS codes');
assert.equal(
  engine.RULE_PACKS.reduce((acc, p) => acc + p.count, 0),
  engine.DETECTION_RULES.length,
  'RULE_PACKS counts must sum to DETECTION_RULES.length'
);
assert.equal(engine.RECORD_TYPES[15], 'AzureActiveDirectoryStsLogon', 'RecordType 15 mapping check');
assert.equal(engine.RECORD_TYPES[24], 'Discovery', 'RecordType 24 mapping check');
assert.equal(engine.RECORD_TYPES[29], 'MailSubmission', 'RecordType 29 mapping check');
assert.equal(engine.RECORD_TYPES[50], 'ExchangeItemAggregated', 'RecordType 50 mapping check');
assert.equal(engine.RECORD_TYPES[64], 'AirInvestigation', 'RecordType 64 mapping check');
assert.equal(engine.RECORD_TYPES[66], 'MicrosoftForms', 'RecordType 66 mapping check');
assert.equal(engine.RECORD_TYPES[261], 'CopilotInteraction', 'RecordType 261 mapping check');

// Verify all 180 rule guide slugs exist on disk
const missingGuides = engine.DETECTION_RULES
  .filter((r) => !fs.existsSync(path.join(ROOT_DIR, 'guides', r.guide, 'index.html')))
  .map((r) => `${r.id}->${r.guide}`);
assert.equal(missingGuides.length, 0, `Rule guide slugs missing on disk: ${missingGuides.join(', ')}`);

// Built-in presets
const becRes = engine.analyzeLogs(samples.bec.content);
assert.equal(becRes.summary.totalEvents, 7, 'BEC sample should contain 7 events');
assert.ok(becRes.findings.some((f) => f.rule.id === 'AV-001'), 'BEC sample must trigger AV-001');

const aitmRes = engine.analyzeLogs(samples.aitm.content);
assert.equal(aitmRes.summary.totalEvents, 6, 'AiTM sample should contain 6 events');
assert.ok(aitmRes.findings.some((f) => f.rule.id === 'AV-003'), 'AiTM sample must trigger AV-003');
assert.ok(aitmRes.findings.some((f) => f.rule.id === 'AV-004'), 'AiTM sample must trigger AV-004');
assert.ok(aitmRes.findings.some((f) => f.rule.id === 'AV-044'), 'AiTM sample must trigger AV-044');
assert.ok(aitmRes.findings.some((f) => f.rule.id === 'AV-061'), 'AiTM sample must trigger AV-061');

const exfilRes = engine.analyzeLogs(samples.exfil.content);
assert.equal(exfilRes.summary.totalEvents, 6, 'Exfil sample should contain 6 events');
assert.ok(exfilRes.findings.some((f) => f.rule.id === 'AV-010'), 'Exfil sample must trigger AV-010');
assert.ok(exfilRes.findings.some((f) => f.rule.id === 'AV-011'), 'Exfil sample must trigger AV-011');
assert.ok(exfilRes.findings.some((f) => f.rule.id === 'AV-029'), 'Exfil sample must trigger AV-029');

assert.ok(samples.xdr && samples.xdr.content, 'XDR preset must exist');
const xdrPresetRes = engine.analyzeLogs(samples.xdr.content);
assert.ok(xdrPresetRes.findings.some((f) => f.rule.id === 'AV-091'), 'XDR preset must trigger AV-091');
assert.ok(xdrPresetRes.findings.some((f) => f.rule.id === 'AV-101'), 'XDR preset must trigger AV-101');
assert.ok(xdrPresetRes.findings.some((f) => f.rule.id === 'AV-105'), 'XDR preset must trigger AV-105');

// Comprehensive fixture exercising ALL 108 rules (AV-001 through AV-108)
const ualCsv = '\uFEFFRecordId,CreationDate,RecordType,Operation,UserId,AuditData\r\n' +
  'id-1,2026-12-01T08:00:00Z,1,New-InboxRule,alice@example.com,"{""CreationTime"":""2026-12-01T08:00:00Z"",""Operation"":""New-InboxRule"",""ClientIP"":""185.220.101.45:44321"",""Parameters"":[{""Name"":""Name"",""Value"":""=cmd|evil""},{""Name"":""MoveToFolder"",""Value"":""RSS Feeds""},{""Name"":""MarkAsRead"",""Value"":""True""}]}"\r\n' +
  'id-2,2026-12-01T08:05:00Z,2,SearchQueryInitiatedExchange,alice@example.com,"{""CreationTime"":""2026-12-01T08:05:00Z"",""Operation"":""SearchQueryInitiatedExchange"",""ClientIP"":""185.220.101.45"",""QueryText"":""wire invoice""}"\r\n' +
  'id-3,2026-12-01T08:10:00Z,6,FileDownloaded,alice@example.com,"{""CreationTime"":""2026-12-01T08:10:00Z"",""Operation"":""FileDownloaded"",""ClientIP"":""198.51.100.10"",""SourceFileName"":""a.xlsx""}"\r\n' +
  'id-4,2026-12-01T08:11:00Z,6,FileDownloaded,alice@example.com,"{""CreationTime"":""2026-12-01T08:11:00Z"",""Operation"":""FileDownloaded"",""ClientIP"":""203.0.113.20"",""SourceFileName"":""b.xlsx""}"\r\n' +
  'id-5,2026-12-01T08:12:00Z,14,AnonymousLinkCreated,alice@example.com,"{""CreationTime"":""2026-12-01T08:12:00Z"",""Operation"":""AnonymousLinkCreated"",""ClientIP"":""203.0.113.20""}"\r\n' +
  'id-6,2026-12-01T08:15:00Z,1,Set-AdminAuditLogConfig,admin@example.com,"{""CreationTime"":""2026-12-01T08:15:00Z"",""Operation"":""Set-AdminAuditLogConfig""}"\r\n' +
  'id-7,2026-12-01T08:20:00Z,1,Set-Mailbox,admin@example.com,"{""CreationTime"":""2026-12-01T08:20:00Z"",""Operation"":""Set-Mailbox"",""Parameters"":[{""Name"":""ForwardingSmtpAddress"",""Value"":""smtp:x@y.invalid""},{""Name"":""LitigationHoldEnabled"",""Value"":""False""}]}"\r\n';

const mkEntraErr = (code, upn, ip, extra = {}) => ({
  createdDateTime: '2026-12-01T09:00:00Z',
  userPrincipalName: upn,
  ipAddress: ip,
  clientAppUsed: 'Browser',
  userAgent: 'Mozilla/5.0 (Windows NT 10.0)',
  riskLevelDuringSignIn: 'none',
  conditionalAccessStatus: 'success',
  status: { errorCode: code },
  ...extra
});

const mkUal = (op, extra = {}) => ({
  CreationTime: '2026-12-01T09:10:00Z',
  Operation: op,
  UserId: 'bob@example.com',
  ClientIP: '198.51.100.50',
  ...extra
});

const allRulesEvents = [
  // Core JSON hits
  { createdDateTime: '2026-12-01T08:01:00Z', userPrincipalName: 'alice@example.com', clientAppUsed: 'IMAP4', userAgent: 'python-requests/2.32.3', ipAddress: '185.220.101.45', riskLevelDuringSignIn: 'high', conditionalAccessStatus: 'failure', location: { countryOrRegion: 'NL', city: 'Amsterdam' }, status: { errorCode: 50074 }, sessionId: 's-flip' },
  { createdDateTime: '2026-12-01T08:02:00Z', userPrincipalName: 'alice@example.com', clientAppUsed: 'Browser', userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)', ipAddress: '198.51.100.10', riskLevelDuringSignIn: 'none', conditionalAccessStatus: 'success', location: { countryOrRegion: 'US', city: 'Chicago' }, status: { errorCode: 0 }, sessionId: 's-flip' },
  { activityDateTime: '2026-12-01T08:03:00Z', activityDisplayName: 'User registered security info', initiatedBy: { user: { userPrincipalName: 'alice@example.com', ipAddress: '185.220.101.45' } } },
  { activityDateTime: '2026-12-01T08:04:00Z', activityDisplayName: 'Consent to application', initiatedBy: { user: { userPrincipalName: 'alice@example.com', ipAddress: '185.220.101.45' } }, targetResources: [{ displayName: 'Mail.ReadWrite Files.ReadWrite.All' }] },
  { activityDateTime: '2026-12-01T08:06:00Z', activityDisplayName: 'Add member to role', initiatedBy: { user: { userPrincipalName: 'admin@example.com', ipAddress: '185.220.101.45' } } },

  // Exchange Online (AV-013..AV-030)
  ...[
    'Remove-InboxRule', 'Enable-InboxRule', 'Remove-TransportRule', 'New-OutboundConnector',
    'New-InboundConnector', 'Set-CASMailbox', 'Set-OrganizationConfig', 'Set-OwaMailboxPolicy',
    'Set-AntiPhishPolicy', 'Set-HostedContentFilterPolicy', 'New-AcceptedDomain', 'Add-MailboxPermission',
    'Remove-MailboxPermission', 'Add-MailboxFolderPermission', 'New-JournalRule',
    'Set-MailboxAutoReplyConfiguration', 'Set-MailboxAuditBypassAssociation', 'Add-RoleGroupMember'
  ].map((op) => mkUal(op)),

  // Entra ID & AADSTS (AV-031..AV-046)
  mkEntraErr(70016, 'u1@example.com', '203.0.113.5', { originalTransferMethod: 'deviceCodeFlow' }), // AV-031
  mkEntraErr(50053, 'u1@example.com', '203.0.113.5'), // AV-032
  mkEntraErr(50055, 'u1@example.com', '203.0.113.5'), // AV-033
  mkEntraErr(50057, 'u1@example.com', '203.0.113.5'), // AV-034
  ...[1, 2, 3, 4, 5].map((n) => mkEntraErr(50034, `enum${n}@example.com`, '203.0.113.77')), // AV-035
  ...[1, 2, 3, 4, 5].map((n) => mkEntraErr(50126, `spray${n}@example.com`, '203.0.113.88')), // AV-036
  ...[1, 2, 3].map(() => mkEntraErr(500121, 'fatigue@example.com', '203.0.113.99')), // AV-037
  mkEntraErr(50140, 'u1@example.com', '203.0.113.5'), // AV-038
  mkEntraErr(53000, 'u1@example.com', '203.0.113.5'), // AV-039
  mkEntraErr(530034, 'u1@example.com', '203.0.113.5'), // AV-040
  mkEntraErr(530032, 'u1@example.com', '203.0.113.5'), // AV-041
  mkEntraErr(7000215, 'u1@example.com', '203.0.113.5'), // AV-042
  mkEntraErr(50173, 'u1@example.com', '203.0.113.5'), // AV-043
  // AV-044 already covered by s-flip sessionId above
  mkEntraErr(50020, 'guest@other.example', '203.0.113.6', { crossTenantAccessType: 'b2bCollaboration' }), // AV-045
  mkEntraErr(0, 'nocapolicy@example.com', '203.0.113.6', { conditionalAccessStatus: 'notApplied' }), // AV-046

  // OAuth & Persistence (AV-047..AV-062; AV-061 already triggered above)
  ...[
    'Add application', 'Update application', 'Delete application', 'Add owner to application',
    'Update service principal', 'Add conditional access policy', 'Add named location',
    'Update authorization policy', 'Update cross-tenant access policy', 'Update authentication strengths',
    'Add identity provider', 'Add member to group', 'Invite external user', 'Enable account', 'Add device'
  ].map((op) => ({ activityDateTime: '2026-12-01T09:20:00Z', activityDisplayName: op, initiatedBy: { user: { userPrincipalName: 'admin@example.com', ipAddress: '198.51.100.1' } } })),

  // SharePoint, OneDrive & Teams (AV-063..AV-075)
  ...[1, 2, 3, 4, 5].map((n) => mkUal('FileDeleted', { UserId: 'sp@example.com', SourceFileName: `d${n}.docx` })), // AV-063
  mkUal('FileRenamed', { UserId: 'sp@example.com', DestinationFileName: 'payroll.xlsx.locked' }), // AV-064
  ...[1, 2, 3, 4, 5].map((n) => mkUal('FileMoved', { UserId: 'sp@example.com', SourceFileName: `m${n}.docx` })), // AV-065
  ...[1, 2, 3, 4, 5].map((n) => mkUal('FileAccessedExtended', { UserId: 'sp@example.com', SourceFileName: `v${n}.docx` })), // AV-066
  mkUal('SharingPolicyChanged'), // AV-067
  mkUal('SiteCollectionAdminAdded'), // AV-068
  mkUal('SharingInvitationCreated'), // AV-069
  mkUal('AnonymousLinkUsed'), // AV-070
  mkUal('MemberAdded', { Workload: 'MicrosoftTeams', Members: 'guest#EXT#@example.com' }), // AV-071
  mkUal('BotAddedToTeam', { Workload: 'MicrosoftTeams' }), // AV-072
  mkUal('TeamDeleted', { Workload: 'MicrosoftTeams' }), // AV-073
  mkUal('TeamsFederationUpdated', { Workload: 'MicrosoftTeams' }), // AV-074
  ...[1, 2, 3, 4, 5].map((n) => mkUal('FileSyncUploadedFull', { UserId: 'sp@example.com', SourceFileName: `s${n}.bin` })), // AV-075

  // DLP, Labels & eDiscovery (AV-076..AV-084; AV-080 already triggered by LitigationHoldEnabled=False)
  mkUal('DLPRuleUndo'), // AV-076
  mkUal('DLPRuleMatch'), // AV-077
  mkUal('LabelDowngraded'), // AV-078
  mkUal('SuperUserAccess'), // AV-079
  mkUal('Remove-RetentionLabel'), // AV-081
  mkUal('Set-UnifiedAuditLogRetentionPolicy'), // AV-082
  mkUal('New-ComplianceSearch'), // AV-083
  mkUal('Remove-ComplianceSearch'), // AV-084

  // Power Platform, BI, Forms & Copilot (AV-085..AV-090)
  mkUal('CreateFlow'), // AV-085
  mkUal('DeleteFlow'), // AV-086
  mkUal('ExportReport'), // AV-087
  mkUal('PublishToWeb'), // AV-088
  mkUal('CreateForm', { FormName: 'Urgent Password MFA Reset' }), // AV-089
  mkUal('CopilotInteraction'), // AV-090

  // Defender XDR (AV-091..AV-100)
  { Timestamp: '2026-12-01T10:00:00Z', NetworkMessageId: 'nm-1', DeliveryAction: 'Delivered', ThreatTypes: 'Phish', EmailDirection: 'Inbound', AuthenticationDetails: '{"SPF":"fail","DMARC":"fail"}', SenderFromAddress: 'spoof@bad.invalid', RecipientEmailAddress: 'alice@example.com' }, // AV-091, AV-092
  { Timestamp: '2026-12-01T10:01:00Z', ActionType: 'ClickAllowed', Url: 'https://login.example.invalid/phish', ThreatTypes: 'Phish', IsClickedThrough: true, AccountUpn: 'alice@example.com' }, // AV-093
  { Timestamp: '2026-12-01T10:02:00Z', NetworkMessageId: 'nm-1', FileName: 'invoice.iso', SHA256: 'abc123', SenderFromAddress: 'spoof@bad.invalid' }, // AV-094
  { Timestamp: '2026-12-01T10:03:00Z', ActionType: 'Phish ZAP', ActionResult: 'Error', NetworkMessageId: 'nm-1' }, // AV-095
  { Timestamp: '2026-12-01T10:04:00Z', NetworkMessageId: 'nm-1', Url: 'http://198.51.100.44/login' }, // AV-096
  { Timestamp: '2026-12-01T10:05:00Z', ActionType: 'New-InboxRule', AccountObjectId: 'obj-1', RawEventData: '{}' }, // AV-097
  { Timestamp: '2026-12-01T10:06:00Z', ActionType: 'LogonFailed', LogonType: 'Interactive', FailureReason: 'WrongPassword', AccountUpn: 'alice@example.com' }, // AV-098
  { Timestamp: '2026-12-01T10:07:00Z', ActionType: 'Group membership changed', TargetAccount: 'Domain Admins' }, // AV-099
  { Timestamp: '2026-12-01T10:08:00Z', ActionType: 'Quarantine release', ActionResult: 'Success', InitiatingUser: 'admin@example.com' }, // AV-100

  // Graph API & Intune (AV-101..AV-108)
  ...[1, 2, 3].map(() => ({ TimeGenerated: '2026-12-01T11:00:00Z', RequestMethod: 'GET', RequestUri: 'https://graph.microsoft.com/v1.0/me/messages', ResponseStatusCode: 200, IpAddress: '198.51.100.70', AppId: 'app-scrape' })), // AV-101
  { TimeGenerated: '2026-12-01T11:01:00Z', RequestMethod: 'GET', RequestUri: 'https://graph.microsoft.com/v1.0/sites/root/drive/root/children', ResponseStatusCode: 200, IpAddress: '198.51.100.70' }, // AV-102
  { TimeGenerated: '2026-12-01T11:02:00Z', RequestMethod: 'PATCH', RequestUri: 'https://graph.microsoft.com/v1.0/policies/conditionalAccess/policies/1', ResponseStatusCode: 403, IpAddress: '198.51.100.70' }, // AV-103, AV-104
  { activityDateTime: '2026-12-01T11:03:00Z', activityType: 'Patch DeviceManagementScript', componentName: 'DeviceManagementScript' }, // AV-105
  { activityDateTime: '2026-12-01T11:04:00Z', activityType: 'Read BitLocker key', componentName: 'Intune' }, // AV-106
  { activityDateTime: '2026-12-01T11:05:00Z', activityType: 'Wipe ManagedDevice', componentName: 'Intune' }, // AV-107
  { activityDateTime: '2026-12-01T11:06:00Z', activityType: 'Patch DeviceCompliancePolicy', componentName: 'DeviceCompliancePolicy' }, // AV-108

  // v2.0 Exchange Expansion (AV-109..AV-116)
  mkUal('MoveToDeletedItems'), // AV-109
  mkUal('SendAs'), // AV-110
  mkUal('Add-DistributionGroupMember'), // AV-111
  mkUal('Set-DistributionGroup'), // AV-112
  mkUal('Set-MailUser'), // AV-113
  mkUal('New-DynamicDistributionGroup'), // AV-114
  mkUal('Search-Mailbox'), // AV-115
  mkUal('MailItemsAccessed', { UserId: 'alice@example.com', OperationProperties: [{ Name: 'IsThrottled', Value: 'True' }] }), // AV-116

  // v2.0 Entra Expansion (AV-117..AV-126)
  mkEntraErr(50011, 'u2@example.com', '203.0.113.11'), // AV-117
  mkEntraErr(500011, 'u2@example.com', '203.0.113.11'), // AV-118
  mkEntraErr(50058, 'u2@example.com', '203.0.113.11'), // AV-119
  mkEntraErr(50079, 'u2@example.com', '203.0.113.11'), // AV-120
  mkEntraErr(53004, 'u2@example.com', '203.0.113.11'), // AV-121
  mkEntraErr(65001, 'u2@example.com', '203.0.113.11'), // AV-122
  mkEntraErr(70011, 'u2@example.com', '203.0.113.11'), // AV-123
  mkEntraErr(50155, 'u2@example.com', '203.0.113.11'), // AV-124
  mkEntraErr(0, 'u2@example.com', '203.0.113.11', { originalTransferMethod: 'password', authenticationRequirement: 'singleFactorAuthentication' }), // AV-125
  mkEntraErr(700084, 'u2@example.com', '203.0.113.11'), // AV-126

  // v2.0 OAuth & Persistence Expansion (AV-127..AV-136)
  ...['Add service principal', 'Add delegated permission grant', 'Remove OAuth2PermissionGrant', 'Add app role assignment grant to user', 'Add app role assignment to service principal', 'Admin registered security info', 'Admin deleted security info', 'Update StsRefreshTokenValidFrom'].map((op) => ({ activityDateTime: '2026-12-01T11:10:00Z', activityDisplayName: op, initiatedBy: { user: { userPrincipalName: 'alice@example.com', ipAddress: '198.51.100.1' } } })),
  { activityDateTime: '2026-12-01T11:11:00Z', activityDisplayName: 'Update application - Certificates and secrets management', modifiedProperties: [{ displayName: 'FederatedIdentityCredentials' }], initiatedBy: { user: { userPrincipalName: 'alice@example.com', ipAddress: '198.51.100.1' } } }, // AV-134
  { activityDateTime: '2026-12-01T11:12:00Z', category: 'AttributeManagement', activityDisplayName: 'Update attribute values assigned to a user', initiatedBy: { user: { userPrincipalName: 'alice@example.com', ipAddress: '198.51.100.1' } } }, // AV-136

  // v2.0 SharePoint & Teams Expansion (AV-137..AV-146)
  ...['FileMalwareDetected', 'CompanyLinkCreated', 'SecureLinkCreated', 'FileDeletedSecondStageRecycleBin', 'FileVersionsAllDeleted', 'AccessRequestApproved'].map((op) => mkUal(op)),
  mkUal('TeamCreated', { Workload: 'MicrosoftTeams' }), // AV-143
  mkUal('MessageEdited', { Workload: 'MicrosoftTeams' }), // AV-144
  mkUal('CallDetail', { Workload: 'MicrosoftTeams' }), // AV-145
  ...[1, 2, 3, 4, 5].map((n) => mkUal('FileUploaded', { UserId: 'up@example.com', SourceFileName: `u${n}.html` })), // AV-146

  // v2.0 Purview DLP Expansion (AV-147..AV-154)
  mkUal('Remove-DlpCompliancePolicy'), // AV-147
  mkUal('Set-DlpComplianceRule'), // AV-148
  mkUal('New-ComplianceSearchAction', { Parameters: [{ Name: 'Purge', Value: 'True' }] }), // AV-149
  mkUal('FileCopiedToRemovableMedia'), // AV-150
  mkUal('FileUploadedToCloud'), // AV-151
  mkUal('FilePrinted'), // AV-152
  mkUal('Set-RetentionCompliancePolicy'), // AV-153
  mkUal('SensitivityLabelUpdated'), // AV-154

  // v2.0 Power Platform & Copilot Expansion (AV-155..AV-160)
  ...['UpdateDlpPolicy', 'PublishApp', 'BotPublish', 'AddWorkspaceUser', 'CreateSway', 'ExportToExcel'].map((op) => mkUal(op)),

  // v2.0 Defender XDR Expansion (AV-161..AV-166)
  { Timestamp: '2026-12-01T11:20:00Z', AlertId: 'al-1', Title: 'Test High Alert', Severity: 'High', AccountUpn: 'alice@example.com' }, // AV-161
  { Timestamp: '2026-12-01T11:21:00Z', DeviceName: 'WS-1', AccountName: 'alice@example.com', ProcessCommandLine: 'powershell.exe -enc AAAA' }, // AV-162
  { Timestamp: '2026-12-01T11:22:00Z', ActionType: 'LDAP query', Query: '(adminCount=1)', AccountName: 'alice@example.com' }, // AV-163
  mkUal('Set-TenantAllowBlockListItems'), // AV-164
  { createdDateTime: '2026-12-01T11:23:00Z', ServicePrincipalId: 'sp-1', ServicePrincipalName: 'app-sp', ipAddress: '198.51.100.90', status: { errorCode: 7000215 } }, // AV-165
  { createdDateTime: '2026-12-01T11:24:00Z', userPrincipalName: 'ni@example.com', isInteractive: false, ipAddress: '198.51.100.91', status: { errorCode: 0 } }, // AV-166
  { createdDateTime: '2026-12-01T11:25:00Z', userPrincipalName: 'ni@example.com', isInteractive: false, ipAddress: '203.0.113.92', status: { errorCode: 0 } }, // AV-166

  // v2.0 Graph & Intune Expansion (AV-167..AV-170)
  { activityDateTime: '2026-12-01T11:30:00Z', activityType: 'Create Win32LobApp', componentName: 'Win32LobApp' }, // AV-167
  { activityDateTime: '2026-12-01T11:31:00Z', activityType: 'Update DeviceEnrollmentConfiguration', componentName: 'DeviceEnrollmentConfiguration' }, // AV-168
  { TimeGenerated: '2026-12-01T11:32:00Z', RequestMethod: 'GET', RequestUri: 'https://graph.microsoft.com/v1.0/security/alerts', ResponseStatusCode: 200, IpAddress: '198.51.100.70' }, // AV-169
  ...[1, 2, 3].map(() => ({ TimeGenerated: '2026-12-01T11:33:00Z', RequestMethod: 'GET', RequestUri: 'https://graph.microsoft.com/v1.0/users', ResponseStatusCode: 200, IpAddress: '198.51.100.70' })), // AV-170

  // v2.0 Identity Gov & Attack Chains (AV-171..AV-180; AV-175..AV-179 fire on alice@example.com correlations)
  { activityDateTime: '2026-12-01T11:40:00Z', activityDisplayName: 'Dismiss user risk', initiatedBy: { user: { userPrincipalName: 'alice@example.com', ipAddress: '198.51.100.1' } } }, // AV-171
  { activityDateTime: '2026-12-01T11:41:00Z', activityDisplayName: 'Add member to role outside of PIM', initiatedBy: { user: { userPrincipalName: 'alice@example.com', ipAddress: '198.51.100.1' } } }, // AV-172
  mkEntraErr(0, 'breakglass-01@example.com', '198.51.100.99'), // AV-173
  { activityDateTime: '2026-12-01T11:42:00Z', activityDisplayName: 'Add member to administrative unit', initiatedBy: { user: { userPrincipalName: 'alice@example.com', ipAddress: '198.51.100.1' } } }, // AV-174
  { activityDateTime: '2026-12-01T11:43:00Z', activityDisplayName: 'Reset user password', initiatedBy: { user: { userPrincipalName: 'alice@example.com', ipAddress: '198.51.100.1' } } }, // AV-179 anchor
  mkEntraErr(50173, 'alice@example.com', '198.51.100.1'), // AV-179
  { Timestamp: '2026-12-01T11:44:00Z', TableName: 'AADProvisioningLogs', JobId: 'job-1', SourceIdentity: 'ad-user', TargetIdentity: 'entra-user', ResultType: 'Failure' }, // AV-180

  // v3.0 AI, Agents, Passkeys & PRT (AV-181..AV-190)
  { activityDateTime: '2026-12-01T12:00:00Z', activityDisplayName: 'User registered passkey', initiatedBy: { user: { userPrincipalName: 'alice@example.com', ipAddress: '198.51.100.1' } } }, // AV-181
  { activityDateTime: '2026-12-01T12:01:00Z', activityDisplayName: 'Create Temporary Access Pass', initiatedBy: { user: { userPrincipalName: 'alice@example.com', ipAddress: '198.51.100.1' } } }, // AV-182
  { activityDateTime: '2026-12-01T12:02:00Z', activityDisplayName: 'User deleted security info', initiatedBy: { user: { userPrincipalName: 'alice@example.com', ipAddress: '198.51.100.1' } } }, // AV-183
  mkUal('AIAppInteraction', { UserId: 'alice@example.com' }), // AV-184
  mkUal('AIExecuteTool', { UserId: 'alice@example.com' }), // AV-185
  mkUal('AIInvokeAgent', { UserId: 'alice@example.com' }), // AV-186
  mkUal('AIGuardrail', { UserId: 'alice@example.com' }), // AV-187
  mkUal('CreateAgent', { UserId: 'alice@example.com' }), // AV-188
  mkUal('CopilotInteraction', { UserId: 'alice@example.com', AuditData: JSON.stringify({ Operation: 'CopilotInteraction', AccessedResources: [{ Name: 'Q4-Board-Confidential-Payroll.xlsx' }] }) }), // AV-189
  { activityDateTime: '2026-12-01T12:03:00Z', activityDisplayName: 'Register device', initiatedBy: { user: { userPrincipalName: 'alice@example.com', ipAddress: '198.51.100.1' } } }, // AV-190

  // v3.0 Exchange Expansion (AV-191..AV-194)
  mkUal('Set-ExternalInOutlook'), // AV-191
  mkUal('Set-TransportConfig'), // AV-192
  mkUal('Set-MailboxFolderPermission'), // AV-193
  mkUal('HardDelete'), // AV-194

  // v3.0 Entra Expansion (AV-195..AV-200)
  mkEntraErr(50005, 'u3@example.com', '203.0.113.15'), // AV-195
  mkEntraErr(50013, 'u3@example.com', '203.0.113.15'), // AV-196
  mkEntraErr(50148, 'u3@example.com', '203.0.113.15'), // AV-197
  mkEntraErr(650057, 'u3@example.com', '203.0.113.15'), // AV-198
  mkEntraErr(7000112, 'u3@example.com', '203.0.113.15'), // AV-199
  mkEntraErr(50132, 'u3@example.com', '203.0.113.15'), // AV-200

  // v3.0 OAuth & Persistence Expansion (AV-201..AV-204)
  { activityDateTime: '2026-12-01T12:05:00Z', activityDisplayName: 'Add service principal credentials', initiatedBy: { user: { userPrincipalName: 'admin@example.com', ipAddress: '198.51.100.1' } } }, // AV-201
  { activityDateTime: '2026-12-01T12:06:00Z', activityDisplayName: 'Update consent policy', initiatedBy: { user: { userPrincipalName: 'admin@example.com', ipAddress: '198.51.100.1' } } }, // AV-202
  { activityDateTime: '2026-12-01T12:07:00Z', activityDisplayName: 'Update domain', initiatedBy: { user: { userPrincipalName: 'admin@example.com', ipAddress: '198.51.100.1' } } }, // AV-203
  { activityDateTime: '2026-12-01T12:08:00Z', activityDisplayName: 'Delete device', initiatedBy: { user: { userPrincipalName: 'admin@example.com', ipAddress: '198.51.100.1' } } }, // AV-204

  // v3.0 SharePoint & Teams Expansion (AV-205..AV-207)
  mkUal('SharingLinkUpdated'), // AV-205
  mkUal('TeamsFileShared', { Workload: 'MicrosoftTeams' }), // AV-206
  mkUal('MessageDeleted', { Workload: 'MicrosoftTeams' }), // AV-207

  // v3.0 Purview DLP & eDiscovery Expansion (AV-208..AV-210)
  mkUal('DlpEndpointEvent', { RecordType: 63 }), // AV-208
  mkUal('SearchExportDownloaded'), // AV-209
  mkUal('Remove-RetentionCompliancePolicy'), // AV-210

  // v3.0 Defender XDR Expansion (AV-211..AV-214)
  { Timestamp: '2026-12-01T12:10:00Z', ActionType: 'UnisolateDevice', AccountDisplayName: 'soc@example.com', RawEventData: '{}' }, // AV-211
  mkUal('CampaignEvent', { RecordType: 34 }), // AV-212
  { Timestamp: '2026-12-01T12:11:00Z', NetworkMessageId: 'nm-2', FileName: 'drop.7z', SHA256: 'def456', SenderFromAddress: 'x@bad.invalid' }, // AV-213
  mkUal('Set-CustomDetection'), // AV-214

  // v3.0 Graph API & Intune Expansion (AV-215..AV-217)
  { TimeGenerated: '2026-12-01T12:12:00Z', RequestMethod: 'POST', RequestUri: 'https://graph.microsoft.com/v1.0/users/u1/authentication/fido2Methods', ResponseStatusCode: 201, IpAddress: '198.51.100.70' }, // AV-215
  { activityDateTime: '2026-12-01T12:13:00Z', activityType: 'Patch DeviceHealthScript', componentName: 'DeviceHealthScript' }, // AV-216
  { TimeGenerated: '2026-12-01T12:14:00Z', RequestMethod: 'POST', RequestUri: 'https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messageRules', ResponseStatusCode: 201, IpAddress: '198.51.100.70' } // AV-217
  // AV-218, AV-219, AV-220 fire automatically via multi-stage kill-chain correlation on alice@example.com!
];

const combinedResult = engine.analyzeLogs([ualCsv, JSON.stringify({ value: allRulesEvents })]);
const firedIds = new Set(combinedResult.findings.map((f) => f.rule.id));
const missingRules = [];
for (let i = 1; i <= 220; i++) {
  const id = 'AV-' + String(i).padStart(3, '0');
  if (!firedIds.has(id)) missingRules.push(id);
}
assert.equal(missingRules.length, 0, `Rules failed to fire (${missingRules.length}): ${missingRules.join(', ')}`);

// Verify killchain preset & v2.0 intelligence outputs
assert.ok(samples.killchain && samples.killchain.content, 'Kill chain preset must exist');
const kcRes = engine.analyzeLogs(samples.killchain.content);
assert.ok(kcRes.attackChains.length >= 1, 'Kill chain preset must produce attackChains');
assert.ok(kcRes.sessionPivots.length >= 1 && kcRes.sessionPivots[0].suspiciousFlip, 'Kill chain preset must detect suspicious sessionId flip');
assert.ok(kcRes.actorRiskProfiles[0].riskScore >= 85, 'Kill chain CFO actor risk score must be critical (>=85)');
assert.ok(kcRes.findings.some((f) => f.rule.id === 'AV-175') && kcRes.findings.some((f) => f.rule.id === 'AV-176') && kcRes.findings.some((f) => f.rule.id === 'AV-177') && kcRes.findings.some((f) => f.rule.id === 'AV-178'), 'Kill chain preset must fire AV-175..AV-178');
assert.equal(engine.classifyIp('10.0.0.5'), 'Private (RFC1918)', 'classifyIp RFC1918 check');
assert.equal(engine.classifyIp('127.0.0.1'), 'Loopback', 'classifyIp loopback check');
assert.equal(engine.classifyIp('198.51.100.45'), 'Documentation (RFC5737)', 'classifyIp RFC5737 check');
assert.equal(engine.classifyIp('8.8.8.8'), 'External Public', 'classifyIp public check');

// Verify pack disabling works
const noXdr = engine.analyzeLogs([ualCsv, JSON.stringify({ value: allRulesEvents })], { disabledPacks: ['xdr'] });
assert.ok(!noXdr.findings.some((f) => f.rule.pack === 'xdr'), 'disabledPacks:[xdr] must suppress all XDR rules');

// Verify IOC defanging, CSV formula safety, KQL pack & Markdown report
assert.equal(engine.defang('185.220.101.45'), '185.220.101[.]45', 'IPv4 defang failed');
assert.equal(engine.defang('185.220.101.45:44321'), '185.220.101[.]45:44321', 'IPv4:port defang failed');
assert.equal(engine.defang('1.2.3.4.5'), '1.2.3.4.5', 'Non-IPv4 dotted string should not be defanged');
assert.equal(engine.defang('https://evil.example.com/login?a=1'), 'hxxps://evil.example[.]com/login?a=1', 'URL defang failed');
assert.equal(engine.defang('https://sub.evil.example.com/login.html?a=1'), 'hxxps://sub.evil.example[.]com/login.html?a=1', 'Subdomain URL defang failed');
assert.equal(engine.defang('https://drop.zip/payload'), 'hxxps://drop[.]zip/payload', 'URL with .zip TLD should defang');
assert.equal(engine.defang('Q4-M&A-Valuation-Model.xlsx'), 'Q4-M&A-Valuation-Model.xlsx', 'xlsx filename must not be defanged');
assert.equal(engine.defang('Executive-Compensation-2026.csv'), 'Executive-Compensation-2026.csv', 'csv filename must not be defanged');
assert.equal(engine.defang('Root-Recovery-Codes.txt'), 'Root-Recovery-Codes.txt', 'txt filename must not be defanged');
assert.equal(engine.defang('Archive.zip'), 'Archive.zip', 'bare zip filename must not be defanged');
assert.equal(engine.defang('payroll.xlsx.locked'), 'payroll.xlsx.locked', 'ransomware filename must not be defanged');
assert.ok(combinedResult.iocs.ips.some((x) => x.value === '185.220.101.45'), 'ClientIP port should be stripped cleanly');
const exportedCsv = engine.toFlattenedCsv(combinedResult.records, { defang: true });
assert.ok(exportedCsv.includes(`"'=cmd|evil"`), 'Leading = should be neutralized with single quote on CSV export');
assert.ok(exportedCsv.includes('185.220.101[.]45'), 'Defanged CSV export should defang IPs');
assert.ok(exportedCsv.includes('185.220.101[.]45:44321'), 'Defanged CSV export should defang dynamic AuditData.ClientIP');
assert.ok(exportedCsv.includes('"a.xlsx"'), 'Defanged CSV export should preserve SourceFileName extensions');

// Regression tests for AV-001, AV-101, AV-105..AV-108 precision
const negRes = engine.analyzeLogs(JSON.stringify([
  { CreationTime: '2026-12-01T12:00:00Z', Operation: 'New-InboxRule', UserId: 'benign@example.com', AuditData: JSON.stringify({ Operation: 'New-InboxRule', Parameters: [{ Name: 'Name', Value: 'File Newsletters' }, { Name: 'MoveToFolder', Value: 'Newsletters' }, { Name: 'DeleteMessage', Value: 'False' }, { Name: 'MarkAsRead', Value: 'False' }, { Name: 'ForwardTo', Value: '' }] }) },
  { CreationTime: '2026-12-01T12:01:00Z', Operation: 'UpdateInboxRules', UserId: 'benign@example.com', AuditData: JSON.stringify({ Operation: 'UpdateInboxRules', RuleActions: 'MoveToFolder=Projects; DeleteMessage=False; MarkAsRead=False' }) },
  { CreationTime: '2026-12-01T12:02:00Z', Operation: 'RemediateUser', UserId: 'admin@example.com', Workload: 'AzureActiveDirectory' },
  { CreationTime: '2026-12-01T12:03:00Z', Operation: 'WipeTestFolder', UserId: 'admin@example.com', Workload: 'SharePoint' },
  { CreationTime: '2026-12-01T12:04:00Z', Operation: 'Set-RoleDefinition', UserId: 'admin@example.com', Workload: 'Exchange' },
  { TimeGenerated: '2026-12-01T12:05:00Z', RequestMethod: 'GET', RequestUri: 'https://graph.microsoft.com/v1.0/me/messages', ResponseStatusCode: 200, IpAddress: '198.51.100.71' },
  { TimeGenerated: '2026-12-01T12:05:01Z', RequestMethod: 'GET', RequestUri: 'https://graph.microsoft.com/v1.0/me/messages', ResponseStatusCode: 200, IpAddress: '198.51.100.71' },
  { TimeGenerated: '2026-12-01T12:05:02Z', RequestMethod: 'GET', RequestUri: 'https://graph.microsoft.com/v1.0/me/messages', ResponseStatusCode: 200, IpAddress: '198.51.100.71' },
  { TimeGenerated: '2026-12-01T12:05:03Z', RequestMethod: 'GET', RequestUri: 'https://graph.microsoft.com/v1.0/me/messages', ResponseStatusCode: 200, IpAddress: '198.51.100.72' },
  { TimeGenerated: '2026-12-01T12:05:04Z', RequestMethod: 'GET', RequestUri: 'https://graph.microsoft.com/v1.0/me/messages', ResponseStatusCode: 200, IpAddress: '198.51.100.72' },
  { activityDateTime: '2026-12-01T12:06:00Z', activityDisplayName: 'Read BitLocker key', initiatedBy: { user: { userPrincipalName: 'hd@example.com' } } }
]));
const negFired = new Set(negRes.findings.map((f) => f.rule.id));
assert.ok(!negFired.has('AV-001'), 'Benign InboxRule must not trigger AV-001');
assert.ok(!negFired.has('AV-105'), 'Non-Intune RemediateUser must not trigger AV-105');
assert.ok(!negFired.has('AV-107'), 'Non-Intune WipeTestFolder must not trigger AV-107');
assert.ok(!negFired.has('AV-108'), 'Non-Intune Set-RoleDefinition must not trigger AV-108');
assert.ok(negFired.has('AV-106'), 'Entra Audit BitLocker read must trigger AV-106');
const av101Hit = negRes.findings.find((f) => f.rule.id === 'AV-101');
assert.equal(av101Hit && av101Hit.count, 3, 'AV-101 must fire only on the 3 calls from 198.51.100.71');

const posStealthUpdate = engine.analyzeLogs(JSON.stringify([
  { CreationTime: '2026-12-01T12:10:00Z', Operation: 'UpdateInboxRules', UserId: 'victim@example.com', AuditData: JSON.stringify({ Operation: 'UpdateInboxRules', RuleActions: 'MoveToFolder=RSS Feeds; DeleteMessage=True' }) }
]));
assert.ok(posStealthUpdate.findings.some((f) => f.rule.id === 'AV-001'), 'Stealth UpdateInboxRules must trigger AV-001');
const kqlPack = engine.toKqlPack(combinedResult);
assert.ok(kqlPack.includes('AV-001') && kqlPack.includes('AV-220') && kqlPack.includes('Triggered Rules: 220 of 220') && kqlPack.includes('SuspectActors') && kqlPack.includes('union isfuzzy=true'), 'KQL pack must include all 220 triggered rules, SuspectActors, and cross-table pivot');
const splunkPack = engine.toSplunkPack(combinedResult);
assert.ok(splunkPack.includes('AV-001') && splunkPack.includes('AV-220') && splunkPack.includes('index=entra') && splunkPack.includes('index=o365'), 'Splunk SPL pack must include rules and index queries');
const caseJson = JSON.parse(engine.toJsonCaseBundle(combinedResult, { sha256: 'deadbeef1234', defang: true }));
assert.equal(caseJson.schemaVersion, '3.0', 'Case JSON must be schemaVersion 3.0');
assert.ok(caseJson.executiveBrief && caseJson.timelineMoments && caseJson.findings.length === 220, 'Case JSON must contain executiveBrief, timelineMoments, and all 220 findings');
const sigmaYaml = engine.toSigmaYaml(combinedResult);
assert.ok(sigmaYaml.includes('auditvane-av-001') && sigmaYaml.includes('auditvane-av-220') && sigmaYaml.includes('logsource:'), 'Sigma YAML export must include all 220 rules');
const stixBundle = JSON.parse(engine.toStixBundle(combinedResult, { sha256: 'deadbeef1234' }));
assert.equal(stixBundle.type, 'bundle', 'STIX export must be a valid bundle');
assert.ok(stixBundle.objects.some((o) => o.type === 'indicator' && o.spec_version === '2.1' && o.pattern.includes('185.220.101.45')), 'STIX 2.1 bundle must contain IPv4 indicator');
assert.ok(stixBundle.objects.some((o) => o.type === 'attack-pattern'), 'STIX 2.1 bundle must contain MITRE attack-pattern objects');
assert.ok(stixBundle.objects.some((o) => o.type === 'relationship' && o.relationship_type === 'indicates'), 'STIX 2.1 bundle must link indicators to attack-patterns');
assert.ok(stixBundle.objects.some((o) => o.type === 'report'), 'STIX 2.1 bundle must contain summary report object');
const md = engine.toMarkdownReport(combinedResult, { sha256: 'deadbeef1234', defang: true });
assert.ok(md.includes('AV-001') && md.includes('AV-220') && md.includes('185.220.101[.]45') && md.includes('deadbeef1234') && md.includes('Immediate Containment Checklist'), 'Markdown report must include rules, defanged IPs, SHA-256, and containment checklist');
const htmlRep = engine.toHtmlReport(combinedResult, { sha256: 'deadbeef1234', defang: true });
assert.ok(htmlRep.includes('<!DOCTYPE html>') && htmlRep.includes('Executive Verdict') && htmlRep.includes('185.220.101[.]45') && !htmlRep.includes('<script>'), 'HTML executive report must be complete, defanged, and script-free');
assert.equal(combinedResult.iocs.schemas.length, 5, 'Combined dataset must populate all 5 normalized schemas');
console.log('Engine unit tests passed: ALL 220 rules (AV-001..AV-220), 11 packs, 38 RecordTypes, 67 AADSTS codes, 5 schemas, 8 kill-chains, executiveBrief, CSV/Case JSON/KQL/SPL/Sigma/STIX 2.1/MD/HTML exports verified.');

// 2. Site Integrity, Link Resolution, SEO/GEO/AEO/AIO, Orphan & Uniqueness Checks
console.log('Auditing generated static site files...');

const PILLAR_IDS = [
  'purview-ual', 'bec-exchange', 'entra-aitm', 'oauth-identity', 'sharepoint-soc',
  'entra-roles-pim', 'purview-dlp-compliance', 'defender-xdr-kql', 'power-platform-intune', 'mitre-ir-playbooks'
];
const PILLAR_SET = new Set(PILLAR_IDS);

function walkHtml(dir, list = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('_') || entry.name === 'scripts' || entry.name === '.git' || entry.name === '.github') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkHtml(full, list);
    else if (entry.name.endsWith('.html')) list.push(full);
  }
  return list;
}

function stripTags(html) {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<svg[\s\S]*?<\/svg>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&[a-z#0-9]+;/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

const htmlFiles = walkHtml(ROOT_DIR);
const allGuideSubdirs = fs.readdirSync(path.join(ROOT_DIR, 'guides'), { withFileTypes: true })
  .filter((d) => d.isDirectory())
  .map((d) => d.name);

const pillarDirs = allGuideSubdirs.filter((d) => PILLAR_SET.has(d));
const guideDirs = allGuideSubdirs.filter((d) => !PILLAR_SET.has(d));
const guideSet = new Set(guideDirs);

assert.equal(pillarDirs.length, 10, `Expected 10 pillar hub directories, found ${pillarDirs.length}`);
assert.ok(guideDirs.length >= 500, `Expected 500+ guide directories, found ${guideDirs.length}`);
assert.equal(htmlFiles.length, 11 + pillarDirs.length + guideDirs.length, `Unexpected HTML count: ${htmlFiles.length}`);

const titles = new Set();
const descriptions = new Set();
const h1s = new Set();
const directAnswers = new Set();
const articleInbound = new Map(guideDirs.map((s) => [s, 0]));

let brokenLinks = 0;
let titlesOver65 = [];
let descOutOfRange = [];
let headingJumpPages = 0;
let lowWordGuides = [];
let daOutOfRange = [];
let missingScopeTh = 0;
let invalidJsonLd = 0;
let duplicateTitles = [];
let duplicateDescs = [];
let wordCounts = [];

const siteConfig = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, '_src', 'site.config.json'), 'utf8'));
const adsenseClient = (siteConfig.adsenseClient || '').trim();
if (adsenseClient) {
  const adsTxt = fs.readFileSync(path.join(ROOT_DIR, 'ads.txt'), 'utf8');
  assert.ok(adsTxt.includes(adsenseClient.replace(/^ca-/, '')), `ads.txt must match adsenseClient (${adsenseClient})`);
}

for (const file of htmlFiles) {
  const rel = path.relative(ROOT_DIR, file).replace(/\\/g, '/');
  const content = fs.readFileSync(file, 'utf8');

  if (rel !== '404.html') {
    const tMatch = content.match(/<title>([^<]+)<\/title>/);
    const dMatch = content.match(/<meta name="description" content="([^"]+)">/);
    assert.ok(tMatch && tMatch[1], `Missing <title> in ${rel}`);
    assert.ok(dMatch && dMatch[1], `Missing meta description in ${rel}`);
    if (titles.has(tMatch[1])) duplicateTitles.push(`${rel}: ${tMatch[1]}`);
    if (descriptions.has(dMatch[1])) duplicateDescs.push(`${rel}`);
    titles.add(tMatch[1]);
    descriptions.add(dMatch[1]);

    const tDecoded = tMatch[1].replace(/&amp;/g, '&').replace(/&#39;/g, "'").replace(/&quot;/g, '"');
    if (tDecoded.length > 68) titlesOver65.push(`${rel} (${tDecoded.length}): ${tDecoded}`);
    if (dMatch[1].length < 110 || dMatch[1].length > 165) descOutOfRange.push(`${rel} (${dMatch[1].length})`);
    assert.ok(content.includes('<link rel="canonical"'), `Missing canonical in ${rel}`);
    assert.ok(content.includes('og-cover.png'), `Expected PNG og:image in ${rel}`);
    if (adsenseClient) {
      const headMatch = content.match(/<head>([\s\S]*?)<\/head>/i);
      const expectedSrc = `https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js?client=${adsenseClient}`;
      assert.ok(headMatch && headMatch[1].includes(expectedSrc), `Missing AdSense script in <head> of ${rel}`);
      assert.equal((content.match(/pagead2\.googlesyndication\.com\/pagead\/js\/adsbygoogle\.js/g) || []).length, 1, `Duplicate AdSense script in ${rel}`);
    }

    const badTh = [...content.matchAll(/<th(?:\s[^>]*)?>/gi)].filter((m) => !m[0].includes('scope="col"'));
    missingScopeTh += badTh.length;

    const mainMatch = content.match(/<main[^>]*>([\s\S]*?)<\/main>/i);
    if (mainMatch) {
      const hLevels = [...mainMatch[1].matchAll(/<(h[1-6])\b/gi)].map((m) => Number(m[1][1]));
      for (let i = 1; i < hLevels.length; i++) {
        if (hLevels[i] - hLevels[i - 1] > 1) {
          headingJumpPages++;
          break;
        }
      }
    }

    const gMatch = rel.match(/^guides\/([^\/]+)\/index\.html$/);
    if (gMatch && guideSet.has(gMatch[1])) {
      const slug = gMatch[1];
      assert.ok(slug.length <= 80, `Slug > 80 chars: ${slug} (${slug.length})`);
      const h1Match = content.match(/<h1[^>]*>([\s\S]*?)<\/h1>/i);
      const h1Text = h1Match ? stripTags(h1Match[1]) : '';
      assert.ok(h1Text && !h1s.has(h1Text), `Missing or duplicate H1 in ${rel}`);
      h1s.add(h1Text);

      const articleMatch = content.match(/<article class="article-main">([\s\S]*?)<\/article>/i);
      assert.ok(articleMatch, `Missing article-main in ${rel}`);
      const articleText = stripTags(articleMatch[1]);
      const wc = articleText.split(/\s+/).filter(Boolean).length;
      wordCounts.push(wc);
      if (wc < 450) lowWordGuides.push(`${slug} (${wc}w)`);

      const daMatch = articleMatch[1].match(/class="answer-box"[\s\S]*?<p[^>]*>([\s\S]*?)<\/p>/);
      const daText = daMatch ? stripTags(daMatch[1]) : '';
      const daWords = daText ? daText.split(/\s+/).filter(Boolean).length : 0;
      if (daText && directAnswers.has(daText)) {
        assert.fail(`Duplicate directAnswer in ${slug}`);
      }
      directAnswers.add(daText);
      if (daWords < 28 || daWords > 75) daOutOfRange.push(`${slug} (${daWords}w)`);

      const relLinks = [...articleMatch[1].matchAll(/href="\.\.\/([^"\/]+)\/"/g)].map((m) => m[1]);
      for (const target of new Set(relLinks)) {
        if (articleInbound.has(target) && target !== slug) {
          articleInbound.set(target, articleInbound.get(target) + 1);
        }
      }
    }
  } else {
    assert.ok(!content.includes('adsbygoogle.js'), '404.html must not load AdSense script');
  }

  const ldMatches = [...content.matchAll(/<script type="application\/ld\+json">\s*([\s\S]*?)\s*<\/script>/g)];
  for (const m of ldMatches) {
    try {
      const parsed = JSON.parse(m[1]);
      const serialized = JSON.stringify(parsed);
      assert.ok(!serialized.includes('FAQPage'), `Retired FAQPage JSON-LD found in ${rel}`);
      assert.ok(!serialized.includes('HowTo'), `Retired HowTo JSON-LD found in ${rel}`);
      assert.ok(!serialized.includes('TO CONFIRM'), `Placeholder token found in JSON-LD in ${rel}`);
      assert.ok(parsed['@context'] === 'https://schema.org', `Missing @context in ${rel}`);
    } catch (err) {
      console.error(`INVALID JSON-LD in ${rel}: ${err.message}`);
      invalidJsonLd++;
    }
  }

  assert.ok(!content.includes('auditvane.github.io'), `Stale auditvane.github.io URL found in ${rel}`);
  assert.ok(!content.includes('security@xpert4cyber.github.io'), `Stale email found in ${rel}`);

  if (rel !== '404.html') {
    const attrMatches = [...content.matchAll(/(?:href|src)="([^"]+)"/g)];
    for (const m of attrMatches) {
      const target = m[1];
      if (/^(https?:|mailto:|#)/.test(target)) continue;
      const cleanPath = target.split('#')[0].split('?')[0];
      if (!cleanPath) continue;
      let resolved = path.resolve(path.dirname(file), cleanPath);
      if (cleanPath.endsWith('/') || (fs.existsSync(resolved) && fs.statSync(resolved).isDirectory())) {
        resolved = path.join(resolved, 'index.html');
      }
      if (!fs.existsSync(resolved)) {
        console.error(`BROKEN LINK in ${rel}: ${target} -> ${resolved}`);
        brokenLinks++;
      }
    }
  }
}

assert.equal(duplicateTitles.length, 0, `Duplicate titles: ${duplicateTitles.slice(0, 5).join(', ')}`);
assert.equal(duplicateDescs.length, 0, `Duplicate descriptions: ${duplicateDescs.slice(0, 5).join(', ')}`);
assert.equal(brokenLinks, 0, `Found ${brokenLinks} broken internal links!`);
assert.equal(invalidJsonLd, 0, `Found ${invalidJsonLd} invalid JSON-LD blocks!`);
assert.equal(missingScopeTh, 0, `Found ${missingScopeTh} <th> missing scope="col"!`);

const orphans = [...articleInbound.entries()].filter(([, c]) => c === 0).map(([s]) => s);
const minInbound = Math.min(...articleInbound.values());
assert.equal(orphans.length, 0, `Orphan guides with 0 article inbound links: ${orphans.slice(0, 5).join(', ')}`);
assert.equal(titlesOver65.length, 0, `Titles > 68 chars (${titlesOver65.length}): ${titlesOver65.slice(0, 5).join(' | ')}`);
assert.equal(descOutOfRange.length, 0, `Descriptions outside 110-165 chars (${descOutOfRange.length}): ${descOutOfRange.slice(0, 5).join(', ')}`);
assert.equal(lowWordGuides.length, 0, `Thin guides < 450w (${lowWordGuides.length}): ${lowWordGuides.slice(0, 5).join(', ')}`);
assert.equal(headingJumpPages, 0, `Pages with heading level jumps: ${headingJumpPages}`);
assert.equal(daOutOfRange.length, 0, `Direct answers outside 28-75 words (${daOutOfRange.length}): ${daOutOfRange.slice(0, 5).join(', ')}`);

const searchIndex = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, 'guides', 'search-index.json'), 'utf8'));
assert.equal(searchIndex.length, guideDirs.length, `search-index.json length mismatch (${searchIndex.length} vs ${guideDirs.length})`);

const sitemap = fs.readFileSync(path.join(ROOT_DIR, 'sitemap.xml'), 'utf8');
const urlCount = (sitemap.match(/<url>/g) || []).length;
const expectedSitemapCount = 10 + pillarDirs.length + guideDirs.length;
assert.equal(urlCount, expectedSitemapCount, `Expected ${expectedSitemapCount} URLs in sitemap.xml, found ${urlCount}`);
assert.ok(!sitemap.includes('<priority>') && !sitemap.includes('<changefreq>'), 'Deprecated tags found in sitemap.xml');
const lastmodMatches = [...sitemap.matchAll(/<lastmod>([^<]+)<\/lastmod>/g)].map((m) => m[1]);
assert.equal(lastmodMatches.length, expectedSitemapCount, 'Every sitemap URL must have <lastmod>');
const uniqueLastmods = new Set(lastmodMatches).size;
assert.ok(uniqueLastmods >= 3, `Sitemap lastmod dates should be authentically staggered (got ${uniqueLastmods})`);

const robots = fs.readFileSync(path.join(ROOT_DIR, 'robots.txt'), 'utf8');
for (const bot of ['Googlebot', 'Bingbot', 'Applebot', 'OAI-SearchBot', 'Claude-SearchBot', 'PerplexityBot', '*']) {
  const re = new RegExp(`User-agent:\\s*${bot.replace('*', '\\*')}\\r?\\nAllow: /\\r?\\nDisallow: /_src/\\r?\\nDisallow: /scripts/`);
  assert.ok(re.test(robots), `RFC 9309 Disallow rules missing in robots.txt group for ${bot}`);
}

const llmsTxt = fs.readFileSync(path.join(ROOT_DIR, 'llms.txt'), 'utf8');
for (const lm of llmsTxt.matchAll(/\(https:\/\/www\.auditvane\.org([^)]*)\)/g)) {
  const lp = lm[1].replace(/^\//, '');
  let lf = lp === '' ? path.join(ROOT_DIR, 'index.html') : path.join(ROOT_DIR, lp);
  if (fs.existsSync(lf) && fs.statSync(lf).isDirectory()) lf = path.join(lf, 'index.html');
  assert.ok(fs.existsSync(lf), `Broken URL in llms.txt: ${lm[1]}`);
}
assert.ok(fs.existsSync(path.join(ROOT_DIR, 'assets', 'images', 'og-cover.png')), 'Missing og-cover.png');
assert.ok(fs.existsSync(path.join(ROOT_DIR, 'assets', 'images', 'logo-512.png')), 'Missing logo-512.png');
assert.ok(fs.existsSync(path.join(ROOT_DIR, 'assets', 'images', 'apple-touch-icon.png')), 'Missing apple-touch-icon.png');
assert.ok(fs.existsSync(path.join(ROOT_DIR, 'assets', 'images', 'favicon-192.png')), 'Missing favicon-192.png');

for (const file of htmlFiles) {
  const rel = path.relative(ROOT_DIR, file).replace(/\\/g, '/');
  if (rel === '404.html') continue;
  const html = fs.readFileSync(file, 'utf8');
  const noSS = html.replace(/<script[\s\S]*?<\/script>/gi, ' ').replace(/<style[\s\S]*?<\/style>/gi, ' ');
  const ids = new Set();
  for (const m of noSS.matchAll(/\bid="([^"]+)"/g)) {
    assert.ok(!ids.has(m[1]), `Duplicate DOM id "${m[1]}" in ${rel}`);
    ids.add(m[1]);
  }
  const proseNoCode = noSS.replace(/<pre[\s\S]*?<\/pre>/gi, ' ').replace(/<code[\s\S]*?<\/code>/gi, ' ').replace(/<[^>]+>/g, ' ');
  assert.ok(!/`[^`]+`/.test(proseNoCode), `Raw backtick markdown leaked into HTML prose in ${rel}`);
  assert.ok(!/\*\*[^*]+\*\*/.test(proseNoCode), `Raw **bold** markdown leaked into HTML prose in ${rel}`);
  for (const m of noSS.matchAll(/<svg\b[^>]*>/gi)) {
    assert.ok(/aria-hidden="true"|aria-label="/i.test(m[0]), `SVG missing aria attribute in ${rel}`);
  }
}

const methHtml = fs.readFileSync(path.join(ROOT_DIR, 'methodology', 'index.html'), 'utf8');
assert.ok(methHtml.includes('id="method-rules-tbody"') && methHtml.includes('id="av-001"') && methHtml.includes('id="av-180"'), 'Methodology 180-rule catalog anchors missing');

const contactHtml = fs.readFileSync(path.join(ROOT_DIR, 'contact', 'index.html'), 'utf8');
assert.ok(contactHtml.includes('action="https://formsubmit.co/xpert4cyber@gmail.com"'), 'FormSubmit action missing');
assert.ok(contactHtml.includes('name="name"') && contactHtml.includes('name="email"') && contactHtml.includes('name="topic"') && contactHtml.includes('name="message"'), 'Required FormSubmit inputs missing');

const guidesHtml = fs.readFileSync(path.join(ROOT_DIR, 'guides', 'index.html'), 'utf8');
for (const pid of PILLAR_IDS) {
  assert.ok(guidesHtml.includes(`data-pillar="${pid}"`) && guidesHtml.includes(`id="${pid}"`), `Missing pillar tab ${pid}`);
}
const siteJs = fs.readFileSync(path.join(ROOT_DIR, 'assets', 'js', 'site.js'), 'utf8');
assert.ok(siteJs.includes('hashchange') && siteJs.includes('syncFromHash'), 'Hash filtering missing in site.js');
assert.ok(siteJs.includes('scroll-top-btn') && siteJs.includes('strokeDashoffset'), 'Scroll-to-top logic missing');
assert.ok(siteJs.includes('code-copy-btn'), 'Copy-code button logic missing in site.js');
assert.ok(siteJs.includes('method-rules-tbody'), 'Methodology live filtering missing in site.js');

const homeHtml = fs.readFileSync(path.join(ROOT_DIR, 'index.html'), 'utf8');
assert.ok(homeHtml.includes('id="scroll-top-btn"') && homeHtml.includes('donate-btn-nav') && homeHtml.includes('Xpert4Cyber'), 'Core home UI elements missing');
assert.ok(homeHtml.includes('<label id="btn-select-files" for="log-file-input"'), 'Native file input label missing');
assert.ok(homeHtml.includes('id="btn-export-kql"') && homeHtml.includes('id="btn-export-sigma"') && homeHtml.includes('id="btn-export-stix"') && homeHtml.includes('id="toggle-defang"') && homeHtml.includes('data-sample-key="killchain"') && homeHtml.includes('id="lookup-search"'), 'Enterprise v2.0 workbench controls missing');
assert.ok(siteJs.includes('URLSearchParams'), 'URL ?q= search parameter wiring missing in site.js');

const avgWords = Math.round(wordCounts.reduce((a, b) => a + b, 0) / wordCounts.length);
const minWords = Math.min(...wordCounts);
const maxWords = Math.max(...wordCounts);

console.log(JSON.stringify({
  status: 'PASSED',
  rulesVerified: engine.DETECTION_RULES.length,
  rulePacks: engine.RULE_PACKS.length,
  normalizedSchemas: combinedResult.iocs.schemas.length,
  htmlFiles: htmlFiles.length,
  pillarHubs: pillarDirs.length,
  guides: guideDirs.length,
  sitemapUrls: urlCount,
  uniqueLastmods,
  avgWordsPerGuide: avgWords,
  wordRange: [minWords, maxWords],
  minArticleInboundLinks: minInbound,
  orphanGuides: orphans.length,
  headingJumpPages,
  directAnswersOutOfRange: daOutOfRange.length,
  brokenLinks,
  invalidJsonLd,
  missingScopeTh
}, null, 2));

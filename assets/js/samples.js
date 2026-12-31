(function (root) {
  'use strict';

  const SAMPLE_BEC_CSV = [
    'RecordId,CreationDate,RecordType,Operation,UserId,AuditData,AssociatedAdminUnits,AssociatedAdminUnitsNames',
    'a1b2c3d4-0001,2026-12-01T08:12:04Z,15,UserLoggedIn,finance.director@contoso-demo.invalid,"{""CreationTime"":""2026-12-01T08:12:04Z"",""Id"":""a1b2c3d4-0001"",""Operation"":""UserLoggedIn"",""RecordType"":15,""ResultStatus"":""Success"",""UserId"":""finance.director@contoso-demo.invalid"",""ClientIP"":""198.51.100.45:51422"",""Workload"":""AzureActiveDirectory"",""ExtendedProperties"":[{""Name"":""UserAgent"",""Value"":""axios/1.7.7""},{""Name"":""RequestType"",""Value"":""OAuth2:Token""}],""Location"":{""CountryOrRegion"":""NL"",""City"":""Amsterdam""}}",,',
    'a1b2c3d4-0002,2026-12-01T08:14:19Z,2,SearchQueryInitiatedExchange,finance.director@contoso-demo.invalid,"{""CreationTime"":""2026-12-01T08:14:19Z"",""Operation"":""SearchQueryInitiatedExchange"",""RecordType"":2,""ResultStatus"":""Succeeded"",""UserId"":""finance.director@contoso-demo.invalid"",""ClientIP"":""198.51.100.45"",""Workload"":""Exchange"",""QueryText"":""wire transfer OR invoice OR ACH"",""ClientInfoString"":""Client=OWA;Action=Search""}",,',
    'a1b2c3d4-0003,2026-12-01T08:16:40Z,50,MailItemsAccessed,finance.director@contoso-demo.invalid,"{""CreationTime"":""2026-12-01T08:16:40Z"",""Operation"":""MailItemsAccessed"",""RecordType"":50,""ResultStatus"":""Succeeded"",""UserId"":""finance.director@contoso-demo.invalid"",""ClientIPAddress"":""198.51.100.45"",""Workload"":""Exchange"",""ClientInfoString"":""Client=REST;Client=Microsoft.Exchange.WebServices"",""OperationProperties"":[{""Name"":""MailAccessType"",""Value"":""Bind""},{""Name"":""IsThrottled"",""Value"":""False""}],""MailboxOwnerUPN"":""finance.director@contoso-demo.invalid""}",,',
    'a1b2c3d4-0004,2026-12-01T08:18:55Z,1,New-InboxRule,finance.director@contoso-demo.invalid,"{""CreationTime"":""2026-12-01T08:18:55Z"",""Operation"":""New-InboxRule"",""RecordType"":1,""ResultStatus"":""True"",""UserId"":""finance.director@contoso-demo.invalid"",""ClientIP"":""198.51.100.45"",""Workload"":""Exchange"",""Parameters"":[{""Name"":""Name"",""Value"":""..""},{""Name"":""SubjectOrBodyContainsWords"",""Value"":""invoice;wire;payment""},{""Name"":""MoveToFolder"",""Value"":""RSS Feeds""},{""Name"":""MarkAsRead"",""Value"":""True""},{""Name"":""DeleteMessage"",""Value"":""False""}]}",,',
    'a1b2c3d4-0005,2026-12-01T08:21:11Z,1,Set-Mailbox,finance.director@contoso-demo.invalid,"{""CreationTime"":""2026-12-01T08:21:11Z"",""Operation"":""Set-Mailbox"",""RecordType"":1,""ResultStatus"":""True"",""UserId"":""finance.director@contoso-demo.invalid"",""ClientIP"":""198.51.100.45"",""Workload"":""Exchange"",""Parameters"":[{""Name"":""Identity"",""Value"":""finance.director@contoso-demo.invalid""},{""Name"":""ForwardingSmtpAddress"",""Value"":""smtp:accounting-audit@external-drop.invalid""},{""Name"":""DeliverToMailboxAndForward"",""Value"":""True""}]}",,',
    'a1b2c3d4-0006,2026-12-01T09:05:02Z,15,UserLoggedIn,finance.director@contoso-demo.invalid,"{""CreationTime"":""2026-12-01T09:05:02Z"",""Operation"":""UserLoggedIn"",""RecordType"":15,""ResultStatus"":""Success"",""UserId"":""finance.director@contoso-demo.invalid"",""ClientIP"":""203.0.113.24"",""Workload"":""AzureActiveDirectory"",""ExtendedProperties"":[{""Name"":""UserAgent"",""Value"":""Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/131.0""}],""Location"":{""CountryOrRegion"":""US"",""City"":""Chicago""}}",,',
    'a1b2c3d4-0007,2026-12-01T09:11:30Z,9,UserLoginFailed,finance.director@contoso-demo.invalid,"{""CreationTime"":""2026-12-01T09:11:30Z"",""Operation"":""UserLoginFailed"",""RecordType"":9,""ResultStatus"":""Failed"",""UserId"":""finance.director@contoso-demo.invalid"",""ClientIP"":""192.0.2.88"",""Workload"":""AzureActiveDirectory"",""ClientAppId"":""IMAP4"",""ExtendedProperties"":[{""Name"":""UserAgent"",""Value"":""Boto3/1.34 Python/3.11""}]}",,'
  ].join('\n');

  const SAMPLE_AITM_ENTRA = JSON.stringify({
    value: [
      {
        id: 'signin-9001',
        createdDateTime: '2026-12-02T14:02:11Z',
        sessionId: 'sess-aitm-4401',
        userPrincipalName: 'hr.lead@contoso-demo.invalid',
        appDisplayName: 'Office 365 Exchange Online',
        resourceDisplayName: 'Office 365 Exchange Online',
        ipAddress: '203.0.113.77',
        clientAppUsed: 'Browser',
        userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15',
        conditionalAccessStatus: 'success',
        riskLevelDuringSignIn: 'none',
        location: { city: 'Austin', countryOrRegion: 'US' },
        status: { errorCode: 0 }
      },
      {
        id: 'signin-9002',
        createdDateTime: '2026-12-02T14:09:44Z',
        sessionId: 'sess-aitm-4401',
        userPrincipalName: 'hr.lead@contoso-demo.invalid',
        appDisplayName: 'Microsoft 365 Portal',
        resourceDisplayName: 'Microsoft Graph',
        ipAddress: '198.51.100.210',
        clientAppUsed: 'Browser',
        userAgent: 'python-requests/2.32.3',
        conditionalAccessStatus: 'failure',
        riskLevelDuringSignIn: 'high',
        location: { city: 'Frankfurt', countryOrRegion: 'DE' },
        status: { errorCode: 50074 }
      },
      {
        id: 'signin-9003',
        createdDateTime: '2026-12-02T14:11:18Z',
        sessionId: 'sess-aitm-4401',
        userPrincipalName: 'hr.lead@contoso-demo.invalid',
        appDisplayName: 'My Sign-Ins',
        resourceDisplayName: 'Microsoft Graph',
        ipAddress: '198.51.100.210',
        clientAppUsed: 'Browser',
        userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        conditionalAccessStatus: 'success',
        riskLevelDuringSignIn: 'high',
        location: { city: 'Frankfurt', countryOrRegion: 'DE' },
        status: { errorCode: 0 }
      },
      {
        id: 'audit-9004',
        activityDateTime: '2026-12-02T14:12:50Z',
        activityDisplayName: 'User registered security info',
        category: 'UserManagement',
        result: 'success',
        initiatedBy: { user: { userPrincipalName: 'hr.lead@contoso-demo.invalid', ipAddress: '198.51.100.210' } },
        targetResources: [{ displayName: 'Authenticator App - Pixel 8', userPrincipalName: 'hr.lead@contoso-demo.invalid' }]
      },
      {
        id: 'audit-9005',
        activityDateTime: '2026-12-02T14:15:09Z',
        activityDisplayName: 'Consent to application',
        category: 'ApplicationManagement',
        result: 'success',
        initiatedBy: { user: { userPrincipalName: 'hr.lead@contoso-demo.invalid', ipAddress: '198.51.100.210' } },
        targetResources: [{ displayName: 'DocuSign PDF Sync (Mail.ReadWrite Files.ReadWrite.All)' }]
      },
      {
        id: 'signin-9006',
        createdDateTime: '2026-12-02T14:18:33Z',
        userPrincipalName: 'hr.lead@contoso-demo.invalid',
        appDisplayName: 'Legacy Mail Sync',
        resourceDisplayName: 'Office 365 Exchange Online',
        ipAddress: '192.0.2.19',
        clientAppUsed: 'IMAP4',
        userAgent: 'curl/8.7.1',
        conditionalAccessStatus: 'notApplied',
        riskLevelDuringSignIn: 'medium',
        location: { city: 'Bucharest', countryOrRegion: 'RO' },
        status: { errorCode: 0 }
      }
    ]
  }, null, 2);

  const SAMPLE_EXFIL_CSV = [
    'RecordId,CreationDate,RecordType,Operation,UserId,AuditData',
    'sp-001,2026-12-03T19:01:10Z,6,FileDownloaded,it.contractor@contoso-demo.invalid,"{""CreationTime"":""2026-12-03T19:01:10Z"",""Operation"":""FileDownloaded"",""RecordType"":6,""Workload"":""SharePoint"",""UserId"":""it.contractor@contoso-demo.invalid"",""ClientIP"":""203.0.113.14"",""SourceFileName"":""Q4-M&A-Valuation-Model.xlsx"",""SiteUrl"":""https://contoso.sharepoint.com/sites/Finance""}"',
    'sp-002,2026-12-03T19:01:28Z,6,FileDownloaded,it.contractor@contoso-demo.invalid,"{""CreationTime"":""2026-12-03T19:01:28Z"",""Operation"":""FileDownloaded"",""RecordType"":6,""Workload"":""SharePoint"",""UserId"":""it.contractor@contoso-demo.invalid"",""ClientIP"":""203.0.113.14"",""SourceFileName"":""Executive-Compensation-2026.csv"",""SiteUrl"":""https://contoso.sharepoint.com/sites/HR""}"',
    'sp-003,2026-12-03T19:01:55Z,6,FileDownloaded,it.contractor@contoso-demo.invalid,"{""CreationTime"":""2026-12-03T19:01:55Z"",""Operation"":""FileDownloaded"",""RecordType"":6,""Workload"":""OneDrive"",""UserId"":""it.contractor@contoso-demo.invalid"",""ClientIP"":""203.0.113.14"",""SourceFileName"":""Root-Recovery-Codes.txt""}"',
    'sp-004,2026-12-03T19:03:11Z,14,AnonymousLinkCreated,it.contractor@contoso-demo.invalid,"{""CreationTime"":""2026-12-03T19:03:11Z"",""Operation"":""AnonymousLinkCreated"",""RecordType"":14,""Workload"":""OneDrive"",""UserId"":""it.contractor@contoso-demo.invalid"",""ClientIP"":""203.0.113.14"",""ObjectId"":""https://contoso-my.sharepoint.com/personal/it_contractor/Documents/Customer-DB-Export""}"',
    'sp-005,2026-12-03T19:05:44Z,8,Add member to role,it.contractor@contoso-demo.invalid,"{""CreationTime"":""2026-12-03T19:05:44Z"",""Operation"":""Add member to role"",""RecordType"":8,""Workload"":""AzureActiveDirectory"",""UserId"":""it.contractor@contoso-demo.invalid"",""ClientIP"":""203.0.113.14"",""Target"":[{""ID"":""svc-backup-sync@contoso-demo.invalid""}],""ModifiedProperties"":[{""Name"":""Role.DisplayName"",""NewValue"":""Exchange Administrator""}]}"',
    'sp-006,2026-12-03T19:06:12Z,1,Set-MailboxAuditBypassAssociation,it.contractor@contoso-demo.invalid,"{""CreationTime"":""2026-12-03T19:06:12Z"",""Operation"":""Set-MailboxAuditBypassAssociation"",""RecordType"":1,""Workload"":""Exchange"",""UserId"":""it.contractor@contoso-demo.invalid"",""ClientIP"":""203.0.113.14"",""Parameters"":[{""Name"":""Identity"",""Value"":""svc-backup-sync@contoso-demo.invalid""},{""Name"":""AuditBypassEnabled"",""Value"":""True""}]}"'
  ].join('\n');

  const SAMPLE_XDR_GRAPH = JSON.stringify([
    { Timestamp: '2026-12-04T11:02:00Z', NetworkMessageId: 'msg-xdr-001', EmailDirection: 'Inbound', DeliveryAction: 'Delivered', ThreatTypes: 'Phish', SenderFromAddress: 'billing@vendor-spoof.invalid', RecipientEmailAddress: 'ap.manager@contoso-demo.invalid', Subject: 'Urgent Wire Remittance', AuthenticationDetails: 'SPF=fail;DKIM=fail;DMARC=fail' },
    { Timestamp: '2026-12-04T11:03:18Z', ActionType: 'ClickAllowed', AccountUpn: 'ap.manager@contoso-demo.invalid', Url: 'https://198.51.100.77/login/oauth2', ThreatTypes: 'Phish', IsClickedThrough: true, IPAddress: '203.0.113.50' },
    { Timestamp: '2026-12-04T11:04:00Z', NetworkMessageId: 'msg-xdr-001', FileName: 'Remittance_Dec2026.html', SHA256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855' },
    { timeGenerated: '2026-12-04T11:07:10Z', requestMethod: 'GET', requestUri: 'https://graph.microsoft.com/v1.0/me/messages?$top=50', responseStatusCode: 200, appId: '14d82eec-204b-4c2f-b7e8-296a70dab67e', ipAddress: '198.51.100.77', userAgent: 'python-requests/2.32.3' },
    { timeGenerated: '2026-12-04T11:07:15Z', requestMethod: 'GET', requestUri: 'https://graph.microsoft.com/v1.0/me/messages?$skip=50', responseStatusCode: 200, appId: '14d82eec-204b-4c2f-b7e8-296a70dab67e', ipAddress: '198.51.100.77', userAgent: 'python-requests/2.32.3' },
    { timeGenerated: '2026-12-04T11:07:22Z', requestMethod: 'GET', requestUri: 'https://graph.microsoft.com/v1.0/me/messages?$skip=100', responseStatusCode: 200, appId: '14d82eec-204b-4c2f-b7e8-296a70dab67e', ipAddress: '198.51.100.77', userAgent: 'python-requests/2.32.3' },
    { timeGenerated: '2026-12-04T11:08:04Z', requestMethod: 'PATCH', requestUri: 'https://graph.microsoft.com/v1.0/policies/conditionalAccess/policies/ca-001', responseStatusCode: 403, appId: '14d82eec-204b-4c2f-b7e8-296a70dab67e', ipAddress: '198.51.100.77', userAgent: 'python-requests/2.32.3' },
    { activityDateTime: '2026-12-04T11:10:00Z', componentName: 'DeviceManagementScript', activityType: 'Create DeviceManagementScript', activityResult: 'Success', actor: { userPrincipalName: 'admin.ops@contoso-demo.invalid', ipAddress: '198.51.100.77' }, resources: [{ displayName: 'Disable-Defender-Rollout.ps1' }] }
  ], null, 2);

  const SAMPLE_KILLCHAIN = JSON.stringify([
    { id: 'kc-01', createdDateTime: '2026-12-05T09:00:00Z', sessionId: 'sess-kc-900', userPrincipalName: 'cfo@contoso-demo.invalid', ipAddress: '198.51.100.88', clientAppUsed: 'Browser', userAgent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_1)', conditionalAccessStatus: 'success', riskLevelDuringSignIn: 'none', location: { city: 'Chicago', countryOrRegion: 'US' }, status: { errorCode: 0 } },
    { id: 'kc-02', createdDateTime: '2026-12-05T09:02:10Z', sessionId: 'sess-kc-900', userPrincipalName: 'cfo@contoso-demo.invalid', ipAddress: '203.0.113.99', clientAppUsed: 'Browser', userAgent: 'python-requests/2.32.3', conditionalAccessStatus: 'failure', riskLevelDuringSignIn: 'high', location: { city: 'Amsterdam', countryOrRegion: 'NL' }, status: { errorCode: 53004 } },
    { id: 'kc-03', activityDateTime: '2026-12-05T09:04:00Z', activityDisplayName: 'Admin registered security info', resultReason: 'User registered temporary access pass method', initiatedBy: { user: { userPrincipalName: 'cfo@contoso-demo.invalid', ipAddress: '203.0.113.99' } } },
    { id: 'kc-04', activityDateTime: '2026-12-05T09:05:15Z', activityDisplayName: 'Add member to role', initiatedBy: { user: { userPrincipalName: 'cfo@contoso-demo.invalid', ipAddress: '203.0.113.99' } }, targetResources: [{ displayName: 'Security Administrator' }] },
    { id: 'kc-05', activityDateTime: '2026-12-05T09:06:00Z', activityDisplayName: 'Dismiss user risk', initiatedBy: { user: { userPrincipalName: 'cfo@contoso-demo.invalid', ipAddress: '203.0.113.99' } } },
    { id: 'kc-06', CreationTime: '2026-12-05T09:07:30Z', RecordType: 50, Operation: 'MailItemsAccessed', UserId: 'cfo@contoso-demo.invalid', ClientIP: '203.0.113.99', OperationProperties: [{ Name: 'IsThrottled', Value: 'True' }] },
    { id: 'kc-07', CreationTime: '2026-12-05T09:08:40Z', RecordType: 1, Operation: 'New-InboxRule', UserId: 'cfo@contoso-demo.invalid', ClientIP: '203.0.113.99', Parameters: [{ Name: 'Name', Value: '..' }, { Name: 'MoveToFolder', Value: 'RSS Feeds' }, { Name: 'MarkAsRead', Value: 'True' }] },
    { id: 'kc-08', CreationTime: '2026-12-05T09:10:00Z', RecordType: 261, Operation: 'CopilotInteraction', UserId: 'cfo@contoso-demo.invalid', ClientIP: '203.0.113.99', Workload: 'Copilot', AppHost: 'Word' },
    { id: 'kc-09', CreationTime: '2026-12-05T09:11:20Z', RecordType: 13, Operation: 'Remove-DlpCompliancePolicy', UserId: 'cfo@contoso-demo.invalid', ClientIP: '203.0.113.99', Workload: 'SecurityComplianceCenter' },
    { id: 'kc-10', CreationTime: '2026-12-05T09:12:45Z', RecordType: 14, Operation: 'AnonymousLinkCreated', UserId: 'cfo@contoso-demo.invalid', ClientIP: '203.0.113.99', Workload: 'SharePoint', ObjectId: 'https://contoso.sharepoint.com/sites/Board/Q4-Board-Deck.pptx' },
    { id: 'kc-11', Timestamp: '2026-12-05T09:13:10Z', AlertId: 'al-kc-01', Title: 'Suspicious OAuth / AiTM Activity', Severity: 'Critical', AccountUpn: 'cfo@contoso-demo.invalid', DeviceName: 'EXEC-LT-01' },
    { id: 'kc-12', Timestamp: '2026-12-05T09:14:00Z', DeviceName: 'EXEC-LT-01', AccountName: 'cfo@contoso-demo.invalid', ProcessCommandLine: 'powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA', InitiatingProcessFileName: 'winword.exe' },
    { id: 'kc-13', CreationTime: '2026-12-05T09:15:30Z', RecordType: 18, Operation: 'New-TenantAllowBlockListItems', UserId: 'cfo@contoso-demo.invalid', ClientIP: '203.0.113.99', Parameters: [{ Name: 'ListType', Value: 'Url' }, { Name: 'Action', Value: 'Allow' }] },
    { id: 'kc-14', timeGenerated: '2026-12-05T09:16:00Z', requestMethod: 'GET', requestUri: 'https://graph.microsoft.com/v1.0/users?$top=999', responseStatusCode: 200, ipAddress: '203.0.113.99', userAgent: 'python-requests/2.32.3', appId: 'app-kc-01' },
    { id: 'kc-15', timeGenerated: '2026-12-05T09:16:05Z', requestMethod: 'GET', requestUri: 'https://graph.microsoft.com/v1.0/groups?$top=999', responseStatusCode: 200, ipAddress: '203.0.113.99', userAgent: 'python-requests/2.32.3', appId: 'app-kc-01' },
    { id: 'kc-16', timeGenerated: '2026-12-05T09:16:10Z', requestMethod: 'GET', requestUri: 'https://graph.microsoft.com/v1.0/devices?$top=999', responseStatusCode: 200, ipAddress: '203.0.113.99', userAgent: 'python-requests/2.32.3', appId: 'app-kc-01' },
    { id: 'kc-17', CreationTime: '2026-12-05T09:17:00Z', Operation: 'FileUploadedToCloud', UserId: 'cfo@contoso-demo.invalid', ClientIP: '203.0.113.99', SourceFileName: 'Q4-Board-Deck.pptx', TargetDomain: 'personal-cloud.invalid' }
  ], null, 2);

  root.AuditVaneSamples = {
    bec: { label: 'BEC Inbox Rule (UAL CSV)', content: SAMPLE_BEC_CSV },
    aitm: { label: 'AiTM Session Flip + MFA (Entra JSON)', content: SAMPLE_AITM_ENTRA },
    exfil: { label: 'SharePoint Exfil + Audit Bypass', content: SAMPLE_EXFIL_CSV },
    xdr: { label: 'Defender XDR + Graph + Intune', content: SAMPLE_XDR_GRAPH },
    killchain: { label: 'Full Kill Chain + Copilot + DLP', content: SAMPLE_KILLCHAIN }
  };
}(typeof self !== 'undefined' ? self : this));

(function (root) {
  'use strict';

  const SAMPLE_BEC_CSV = [
    'RecordId,CreationDate,RecordType,Operation,UserId,AuditData,AssociatedAdminUnits,AssociatedAdminUnitsNames',
    'a1b2c3d4-0001,2026-12-01T08:12:04Z,15,UserLoggedIn,finance.director@contoso-demo.invalid,"{""CreationTime"":""2026-12-01T08:12:04Z"",""Id"":""a1b2c3d4-0001"",""Operation"":""UserLoggedIn"",""RecordType"":15,""ResultStatus"":""Success"",""UserId"":""finance.director@contoso-demo.invalid"",""ClientIP"":""185.220.101.45:51422"",""Workload"":""AzureActiveDirectory"",""ExtendedProperties"":[{""Name"":""UserAgent"",""Value"":""axios/1.7.7""},{""Name"":""RequestType"",""Value"":""OAuth2:Token""}],""Location"":{""CountryOrRegion"":""NL"",""City"":""Amsterdam""}}",,',
    'a1b2c3d4-0002,2026-12-01T08:14:19Z,2,SearchQueryInitiatedExchange,finance.director@contoso-demo.invalid,"{""CreationTime"":""2026-12-01T08:14:19Z"",""Operation"":""SearchQueryInitiatedExchange"",""RecordType"":2,""ResultStatus"":""Succeeded"",""UserId"":""finance.director@contoso-demo.invalid"",""ClientIP"":""185.220.101.45"",""Workload"":""Exchange"",""QueryText"":""wire transfer OR invoice OR ACH"",""ClientInfoString"":""Client=OWA;Action=Search""}",,',
    'a1b2c3d4-0003,2026-12-01T08:16:40Z,2,MailItemsAccessed,finance.director@contoso-demo.invalid,"{""CreationTime"":""2026-12-01T08:16:40Z"",""Operation"":""MailItemsAccessed"",""RecordType"":2,""ResultStatus"":""Succeeded"",""UserId"":""finance.director@contoso-demo.invalid"",""ClientIPAddress"":""185.220.101.45"",""Workload"":""Exchange"",""ClientInfoString"":""Client=REST;Client=Microsoft.Exchange.WebServices"",""OperationProperties"":[{""Name"":""MailAccessType"",""Value"":""Bind""},{""Name"":""IsThrottled"",""Value"":""False""}],""MailboxOwnerUPN"":""finance.director@contoso-demo.invalid""}",,',
    'a1b2c3d4-0004,2026-12-01T08:18:55Z,1,New-InboxRule,finance.director@contoso-demo.invalid,"{""CreationTime"":""2026-12-01T08:18:55Z"",""Operation"":""New-InboxRule"",""RecordType"":1,""ResultStatus"":""True"",""UserId"":""finance.director@contoso-demo.invalid"",""ClientIP"":""185.220.101.45"",""Workload"":""Exchange"",""Parameters"":[{""Name"":""Name"",""Value"":""..""},{""Name"":""SubjectOrBodyContainsWords"",""Value"":""invoice;wire;payment""},{""Name"":""MoveToFolder"",""Value"":""RSS Feeds""},{""Name"":""MarkAsRead"",""Value"":""True""},{""Name"":""DeleteMessage"",""Value"":""False""}]}",,',
    'a1b2c3d4-0005,2026-12-01T08:21:11Z,1,Set-Mailbox,finance.director@contoso-demo.invalid,"{""CreationTime"":""2026-12-01T08:21:11Z"",""Operation"":""Set-Mailbox"",""RecordType"":1,""ResultStatus"":""True"",""UserId"":""finance.director@contoso-demo.invalid"",""ClientIP"":""185.220.101.45"",""Workload"":""Exchange"",""Parameters"":[{""Name"":""Identity"",""Value"":""finance.director@contoso-demo.invalid""},{""Name"":""ForwardingSmtpAddress"",""Value"":""smtp:accounting-audit@external-drop.invalid""},{""Name"":""DeliverToMailboxAndForward"",""Value"":""True""}]}",,',
    'a1b2c3d4-0006,2026-12-01T09:05:02Z,15,UserLoggedIn,finance.director@contoso-demo.invalid,"{""CreationTime"":""2026-12-01T09:05:02Z"",""Operation"":""UserLoggedIn"",""RecordType"":15,""ResultStatus"":""Success"",""UserId"":""finance.director@contoso-demo.invalid"",""ClientIP"":""198.51.100.24"",""Workload"":""AzureActiveDirectory"",""ExtendedProperties"":[{""Name"":""UserAgent"",""Value"":""Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/131.0""}],""Location"":{""CountryOrRegion"":""US"",""City"":""Chicago""}}",,',
    'a1b2c3d4-0007,2026-12-01T09:11:30Z,9,UserLoginFailed,finance.director@contoso-demo.invalid,"{""CreationTime"":""2026-12-01T09:11:30Z"",""Operation"":""UserLoginFailed"",""RecordType"":9,""ResultStatus"":""Failed"",""UserId"":""finance.director@contoso-demo.invalid"",""ClientIP"":""91.214.124.88"",""Workload"":""AzureActiveDirectory"",""ClientAppId"":""IMAP4"",""ExtendedProperties"":[{""Name"":""UserAgent"",""Value"":""Boto3/1.34 Python/3.11""}]}",,'
  ].join('\n');

  const SAMPLE_AITM_ENTRA = JSON.stringify({
    value: [
      {
        id: 'signin-9001',
        createdDateTime: '2026-12-02T14:02:11Z',
        userPrincipalName: 'hr.lead@contoso-demo.invalid',
        appDisplayName: 'Office 365 Exchange Online',
        resourceDisplayName: 'Office 365 Exchange Online',
        ipAddress: '203.0.113.77',
        clientAppUsed: 'Browser',
        userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
        conditionalAccessStatus: 'success',
        riskLevelDuringSignIn: 'none',
        location: { city: 'Austin', countryOrRegion: 'US' },
        status: { errorCode: 0 }
      },
      {
        id: 'signin-9002',
        createdDateTime: '2026-12-02T14:09:44Z',
        userPrincipalName: 'hr.lead@contoso-demo.invalid',
        appDisplayName: 'Microsoft 365 Portal',
        resourceDisplayName: 'Microsoft Graph',
        ipAddress: '194.26.135.210',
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
        userPrincipalName: 'hr.lead@contoso-demo.invalid',
        appDisplayName: 'My Sign-Ins',
        resourceDisplayName: 'Microsoft Graph',
        ipAddress: '194.26.135.210',
        clientAppUsed: 'Browser',
        userAgent: 'python-requests/2.32.3',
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
        initiatedBy: { user: { userPrincipalName: 'hr.lead@contoso-demo.invalid', ipAddress: '194.26.135.210' } },
        targetResources: [{ displayName: 'Authenticator App - Pixel 8', userPrincipalName: 'hr.lead@contoso-demo.invalid' }]
      },
      {
        id: 'audit-9005',
        activityDateTime: '2026-12-02T14:15:09Z',
        activityDisplayName: 'Consent to application',
        category: 'ApplicationManagement',
        result: 'success',
        initiatedBy: { user: { userPrincipalName: 'hr.lead@contoso-demo.invalid', ipAddress: '194.26.135.210' } },
        targetResources: [{ displayName: 'DocuSign PDF Viewer Sync (Rogue App)' }]
      },
      {
        id: 'signin-9006',
        createdDateTime: '2026-12-02T14:18:33Z',
        userPrincipalName: 'hr.lead@contoso-demo.invalid',
        appDisplayName: 'Legacy Mail Sync',
        resourceDisplayName: 'Office 365 Exchange Online',
        ipAddress: '45.155.205.19',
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
    'sp-001,2026-12-03T19:01:10Z,6,FileDownloaded,it.contractor@contoso-demo.invalid,"{""CreationTime"":""2026-12-03T19:01:10Z"",""Operation"":""FileDownloaded"",""RecordType"":6,""Workload"":""SharePoint"",""UserId"":""it.contractor@contoso-demo.invalid"",""ClientIP"":""104.28.221.14"",""SourceFileName"":""Q4-M&A-Valuation-Model.xlsx"",""SiteUrl"":""https://contoso.sharepoint.com/sites/Finance""}"',
    'sp-002,2026-12-03T19:01:28Z,6,FileDownloaded,it.contractor@contoso-demo.invalid,"{""CreationTime"":""2026-12-03T19:01:28Z"",""Operation"":""FileDownloaded"",""RecordType"":6,""Workload"":""SharePoint"",""UserId"":""it.contractor@contoso-demo.invalid"",""ClientIP"":""104.28.221.14"",""SourceFileName"":""Executive-Compensation-2026.csv"",""SiteUrl"":""https://contoso.sharepoint.com/sites/HR""}"',
    'sp-003,2026-12-03T19:01:55Z,6,FileDownloaded,it.contractor@contoso-demo.invalid,"{""CreationTime"":""2026-12-03T19:01:55Z"",""Operation"":""FileDownloaded"",""RecordType"":6,""Workload"":""OneDrive"",""UserId"":""it.contractor@contoso-demo.invalid"",""ClientIP"":""104.28.221.14"",""SourceFileName"":""AWS-Root-Recovery-Codes.txt""}"',
    'sp-004,2026-12-03T19:03:11Z,14,AnonymousLinkCreated,it.contractor@contoso-demo.invalid,"{""CreationTime"":""2026-12-03T19:03:11Z"",""Operation"":""AnonymousLinkCreated"",""RecordType"":14,""Workload"":""OneDrive"",""UserId"":""it.contractor@contoso-demo.invalid"",""ClientIP"":""104.28.221.14"",""ObjectId"":""https://contoso-my.sharepoint.com/personal/it_contractor/Documents/Customer-DB-Export""}"',
    'sp-005,2026-12-03T19:05:44Z,8,Add member to role,it.contractor@contoso-demo.invalid,"{""CreationTime"":""2026-12-03T19:05:44Z"",""Operation"":""Add member to role"",""RecordType"":8,""Workload"":""AzureActiveDirectory"",""UserId"":""it.contractor@contoso-demo.invalid"",""ClientIP"":""104.28.221.14"",""Target"":[{""ID"":""svc-backup-sync@contoso-demo.invalid""}],""ModifiedProperties"":[{""Name"":""Role.DisplayName"",""NewValue"":""Exchange Administrator""}]}"',
    'sp-006,2026-12-03T19:08:02Z,50,New-ComplianceSearchAction,it.contractor@contoso-demo.invalid,"{""CreationTime"":""2026-12-03T19:08:02Z"",""Operation"":""New-ComplianceSearchAction"",""RecordType"":50,""Workload"":""SecurityComplianceCenter"",""UserId"":""it.contractor@contoso-demo.invalid"",""ClientIP"":""104.28.221.14"",""Parameters"":[{""Name"":""SearchName"",""Value"":""Board_Emails_Dump""},{""Name"":""Export"",""Value"":""True""}]}"'
  ].join('\n');

  root.AuditVaneSamples = {
    bec: { label: 'Sample 1: BEC & Stealth Inbox Rule (UAL CSV)', content: SAMPLE_BEC_CSV },
    aitm: { label: 'Sample 2: AiTM Phishing & Rogue MFA (Entra JSON)', content: SAMPLE_AITM_ENTRA },
    exfil: { label: 'Sample 3: SharePoint Exfil & Role Escalation (UAL CSV)', content: SAMPLE_EXFIL_CSV }
  };
}(typeof self !== 'undefined' ? self : this));

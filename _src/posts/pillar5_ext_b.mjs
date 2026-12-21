export const PILLAR_5_EXT_B = [
  {
    slug: 'sharingrevoked-sharepoint-containment-audit',
    layoutVariant: 'playbook',
    seoTitle: 'SharingRevoked Incident Containment Audit',
    title: 'SharingRevoked Audit Logs: Verifying SharePoint Containment & Anti-Forensics',
    description: 'Confirm unauthorized SharePoint and OneDrive shares closed cleanly—and spot self-revoked insider tracks—using SharingRevoked audit records.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'SharingRevoked SharePoint containment',
    mitreId: 'T1070',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'SharingRevoked logs under Purview RecordType 14 whenever direct permissions or shared access entries are stripped from a SharePoint Online or OneDrive file, folder, or site. Security teams use it both to verify timestamped incident containment and to detect insiders who grant temporary access, retrieve files, and swiftly revoke the grant to pass live permission audits.',
    intro: [
      'Live permission reviews only reveal who can open a document right now; they say nothing about who held access yesterday evening. When incident responders terminate external grants or restore least-privilege ACLs, stakeholders expect verifiable audit timestamps documenting every revocation.',
      'Just as importantly, an employee who grants and promptly revokes access on their own sensitive folder leaves a forensic footprint that live access snapshots completely miss.'
    ],
    deepDive: [
      'Pair SharingRevoked with preceding SharingSet, AddedToSecureLink, and FileDownloaded events on the same ObjectId and TargetUserOrGroupName. Focus on two patterns: authorized responder revocations confirming clean closure of an active incident, and short-lived non-admin grant-and-revoke cycles indicating deliberate concealment after data transfer.'
    ],
    scenario: [
      'During an offboarding audit, SOC review flagged SharingRevoked removing ext.archive@partner-demo.invalid from /sites/Legal/M&A-Drafts at 04:55 UTC by deal.counsel@contoso-demo.invalid from 198.51.100.33. Looking three hours earlier revealed a matching SharingSet followed by nine FileDownloaded events, proving temporary unauthorized exposure before cleanup.'
    ],
    fieldTable: [
      ['Operation: SharingRevoked', 'Direct or shared permission removed from item', 'Short grant-to-revoke cycle by non-admin'],
      ['TargetUserOrGroupName', 'User or group stripped of access', 'External guest, personal email, or contractor'],
      ['ObjectId', 'SharePoint or OneDrive resource modified', 'Sensitive Legal, HR, or Finance folder'],
      ['UserId', 'Actor performing the revocation', 'Verify responder ticket vs. self-cleanup'],
      ['ClientIP', 'IP executing revocation', 'Confirm authorized SOC/admin subnet']
    ],
    comparisonTitle: 'Authorized Remediation vs. Self-Revoked Cover-Up',
    comparisonHeaders: ['Factor', 'SOC Containment', 'Insider Cover-Up'],
    comparisonRows: [
      ['Revoking Actor', 'SharePoint Admin or IR responder', 'Same user who issued SharingSet'],
      ['Duration Open', 'Matches alert-to-fix timeline', 'Brief minutes or hours off-hours'],
      ['Interim Downloads', 'None after containment start', 'Downloads logged before revocation']
    ],
    jsonTitle: 'Sample SharingRevoked AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-06T04:55:17Z",\n  "Operation": "SharingRevoked",\n  "RecordType": 14,\n  "Workload": "SharePoint",\n  "UserId": "deal.counsel@contoso-demo.invalid",\n  "ClientIP": "198.51.100.33",\n  "ObjectId": "https://contoso-demo.sharepoint.com/sites/Legal/Shared Documents/M&A-Drafts",\n  "TargetUserOrGroupName": "ext.archive@partner-demo.invalid"\n}',
    jsonWalkthrough: [
      'Notice the 04:55 UTC off-hours revocation by a non-admin user, warranting backward correlation to SharingSet and FileDownloaded.',
      'During IR closure, preserve the corresponding admin SharingRevoked timestamp as formal containment proof.'
    ],
    commandTitle: 'Audit SharingRevoked & Short-Lived Grants via KQL',
    commandSample: '# PowerShell export for SharingSet & SharingRevoked\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations SharingSet,SharingRevoked -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_ShareRevoked.csv -NoTypeInformation\n\n// Sentinel KQL short-lived grant-and-revoke hunt\nOfficeActivity\n| where Operation in ("SharingSet","SharingRevoked")\n| summarize Granted=minif(TimeGenerated, Operation=="SharingSet"), Revoked=maxif(TimeGenerated, Operation=="SharingRevoked") by OfficeObjectId, TargetUserOrGroupName\n| where isnotempty(Granted) and isnotempty(Revoked) and datetime_diff("hour", Revoked, Granted) <= 6',
    commandOutputTitle: 'Sample Short-Lived Permission Grant Window',
    commandOutputSample: 'OfficeObjectId                             TargetUserOrGroupName              Granted              Revoked\n--------------                             ---------------------              -------              -------\n.../sites/Legal/Shared Documents/M&A-Drafts ext.archive@partner-demo.invalid  2026-12-06T01:58:00Z 2026-12-06T04:55:17Z',
    triageSteps: [
      'Export SharingSet and SharingRevoked covering the full incident or offboarding lookback window.',
      'Confirm authorized admin revocations closed every exposed ObjectId during active containment.',
      'Flag non-admin grant-and-revoke pairs closing inside six hours, especially involving external emails.',
      'Check FileDownloaded and SecureLinkUsed inside the exposure window before closing the case.'
    ],
    verificationChecklist: [
      'All unauthorized SharingSet grants matched by confirmed SharingRevoked records.',
      'Short-lived self-revoked grants checked for interim file downloads.',
      'Live SharePoint Manage Access panel spot-checked after remediation.'
    ],
    pitfalls: [
      'Revoking a direct user grant does not drop access inherited through a parent group or separate Anyone link—audit every permission path on the site.',
      'Bulk permission resets during migrations create legitimate SharingRevoked waves; verify ticket windows before escalating.'
    ],
    faqs: [
      { q: 'Does SharingRevoked erase earlier audit logs?', a: 'No, Purview UAL preserves both the prior grant and subsequent revocation immutably for the retention window.' },
      { q: 'Why inspect revocations during insider-threat hunts?', a: 'Temporary grant-download-revoke cycles hide from live permission scans and only appear inside audit logs.' },
      { q: 'Does SharingRevoked remove Entra guest accounts?', a: 'No, it removes SharePoint item access only; disable unnecessary guest objects in Entra ID separately.' }
    ]
  },
  {
    slug: 'sharingpolicychanged-tenant-exposure-audit',
    layoutVariant: 'reference',
    seoTitle: 'SharingPolicyChanged Tenant Exposure Drift',
    title: 'SharingPolicyChanged: Detecting SharePoint External Sharing Policy Drift',
    description: 'Catch unauthorized relaxation of SharePoint tenant and site sharing rules by monitoring SharingPolicyChanged and SharingCapability values.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'SharingPolicyChanged SharePoint policy drift',
    mitreId: 'T1562',
    relatedRules: ['AV-010', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'SharingPolicyChanged records under Purview RecordType 4 or 14 whenever a SharePoint or Global Administrator modifies tenant-wide or site-level external sharing policies. Detecting shifts from restricted settings toward ExternalUserAndGuestSharing catches misconfigurations and malicious defense evasion immediately—preventing silent weakening of anonymous link blocks, domain allowlists, and link-expiration guardrails.',
    intro: [
      'Organizations spend months locking down SharePoint external sharing—disabling Anyone links, enforcing domain allowlists, and shortening link lifetimes. Yet a single admin click or compromised privileged account can undo those guardrails tenant-wide in seconds.',
      'Monitoring SharingPolicyChanged provides real-time drift detection across SharePoint Admin Center and PowerShell configuration updates before sensitive data starts flowing outside.'
    ],
    deepDive: [
      'Focus on ModifiedProperties, OldValue, NewValue, and SiteUrl (empty or root admin URL indicates tenant-level policy drift). Watch specifically for SharingCapability loosening to ExternalUserAndGuestSharing, DefaultSharingLinkType shifting to AnonymousAccess or Internal, or ExternalUserExpirationRequired changing to False. Pair immediately with AuditVane AV-011 role-escalation checks.'
    ],
    scenario: [
      'At 23:11 UTC, compromised SharePoint Admin svc.spo@contoso-demo.invalid triggered SharingPolicyChanged from 203.0.113.19, loosening /sites/Finance-Archive SharingCapability from Disabled to ExternalUserAndGuestSharing. Alerting caught the drift inside four minutes and reverted the policy before any AnonymousLinkCreated event succeeded.'
    ],
    fieldTable: [
      ['Operation: SharingPolicyChanged', 'Tenant or site sharing rule updated', 'Any unapproved loosening of external sharing'],
      ['SharingCapability / NewValue', 'Effective external sharing tier', 'Shift to ExternalUserAndGuestSharing'],
      ['OldValue', 'Previous hardened baseline value', 'Confirms exact security downgrade direction'],
      ['SiteUrl', 'Affected site collection (or tenant root)', 'Root or confidential site downgrades are critical'],
      ['UserId / ClientIP', 'Admin executing the policy change', 'Verify change ticket and Entra sign-in risk']
    ],
    comparisonTitle: 'Hardened vs. Weakened SharePoint SharingCapability Modes',
    comparisonHeaders: ['Policy Value', 'External Exposure', 'Recommended Posture'],
    comparisonRows: [
      ['Disabled', 'Internal employees only', 'Baseline for HR, Finance, Legal, Security sites'],
      ['ExistingExternalUserSharingOnly', 'Pre-approved guests only', 'Balanced setting for partner hubs'],
      ['ExternalUserSharingOnly', 'Authenticated new guests allowed', 'Require domain allowlist + guest MFA'],
      ['ExternalUserAndGuestSharing', 'Anonymous Anyone links enabled', 'Restrict strictly to governed public sites']
    ],
    jsonTitle: 'Sample SharingPolicyChanged AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-06T23:11:04Z",\n  "Operation": "SharingPolicyChanged",\n  "RecordType": 4,\n  "Workload": "SharePoint",\n  "UserId": "svc.spo@contoso-demo.invalid",\n  "ClientIP": "203.0.113.19",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/Finance-Archive",\n  "ModifiedProperties": [\n    { "Name": "SharingCapability", "OldValue": "Disabled", "NewValue": "ExternalUserAndGuestSharing" }\n  ]\n}',
    jsonWalkthrough: [
      'Comparing OldValue (Disabled) to NewValue (ExternalUserAndGuestSharing) exposes an immediate two-tier security downgrade on Finance-Archive.',
      'Always verify whether AnonymousLinkCreated or AddedToSecureLink fired immediately after the policy loosened.'
    ],
    commandTitle: 'Alert on SharePoint Sharing Policy Drift via PowerShell & KQL',
    commandSample: '# PowerShell export for sharing policy modifications\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations SharingPolicyChanged -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_PolicyDrift.csv -NoTypeInformation\n\n// Sentinel KQL external sharing loosening alert\nOfficeActivity\n| where Operation == "SharingPolicyChanged"\n| project TimeGenerated, UserId, ClientIP, SiteUrl, ModifiedProperties\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Policy Drift Alert Row',
    commandOutputSample: 'TimeGenerated        UserId                       ClientIP      SiteUrl                                                 Old->New\n-------------        ------                       --------      -------                                                 --------\n2026-12-06T23:11:04Z svc.spo@contoso-demo.invalid 203.0.113.19  https://contoso-demo.sharepoint.com/sites/Finance-Archive Disabled -> ExternalUserAndGuestSharing',
    triageSteps: [
      'Validate every SharingPolicyChanged event against approved IT change tickets immediately.',
      'Check Entra ID audit logs for privileged role changes or risky sign-ins tied to the modifying admin.',
      'Inspect subsequent AnonymousLinkCreated, SecureLinkCreated, and SharingInvitationCreated logs for abuse during the open window.',
      'Revert unauthorized policy downgrades immediately via SharePoint Admin Center or PowerShell.'
    ],
    verificationChecklist: [
      'Unauthorized sharing capability downgrade reverted to baseline.',
      'No rogue external or anonymous links survived inside the exposure window.',
      'Modifying admin account reviewed for credential compromise or excessive PIM rights.'
    ],
    pitfalls: [
      'Site-level SharingCapability cannot exceed the tenant-level cap, yet raising the tenant cap suddenly exposes previously capped sites—monitor both tenant and site updates.',
      'PowerShell scripts managing SPO settings may emit Set-SPOTenant events under related SharePoint admin telemetry alongside SharingPolicyChanged.'
    ],
    faqs: [
      { q: 'Does lowering tenant sharing immediately disable existing links?', a: 'Setting tenant sharing to Disabled blocks existing Anyone and external links from resolving externally until re-enabled.' },
      { q: 'Who can trigger SharingPolicyChanged?', a: 'SharePoint Administrators and Global Administrators (plus delegated site settings on narrower toggles).' },
      { q: 'Why pair SharingPolicyChanged with AV-011?', a: 'Attackers frequently escalate into SharePoint Administrator right before relaxing sharing policies to stage exfiltration.' }
    ]
  },
  {
    slug: 'sitecollectioncreated-shadow-site-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'SiteCollectionCreated Shadow Site Hunt',
    title: 'SiteCollectionCreated: Hunting Shadow SharePoint Sites & Staging Hubs',
    description: 'Detect unauthorized SharePoint site collections created for staging, phishing lures, or shadow collaboration using SiteCollectionCreated audit logs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'SiteCollectionCreated SharePoint audit',
    mitreId: 'T1074',
    relatedRules: ['AV-010', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'SiteCollectionCreated fires under Purview RecordType 4 whenever a user, Microsoft 365 Group, or administrator provisions a new SharePoint Online site collection. Because self-service creation lets insiders or compromised accounts spin up unmonitored staging sites outside DLP exclusions or naming conventions, tracking SiteCollectionCreated prevents shadow repositories and brand-spoofed external portals.',
    intro: [
      'Monitoring existing Finance and Legal sites leaves a blind spot if attackers or insiders can spin up brand-new SharePoint sites in seconds. A freshly provisioned site named Temp-Export or Billing-Portal rarely appears in department-scoped alert lists.',
      'Self-service site and Team creation also grants the creator Owner/Site Collection Administrator privileges on the new container—giving them full control over sharing and Recycle Bin purging inside that hub.'
    ],
    deepDive: [
      'Inspect SiteUrl, UserId, ClientIP, and SiteTemplate. Watch for unexpected site names impersonating IT Support, Invoices, or Partners, sites created from anomalous ClientIPs, and brand-new sites that immediately receive SharingPolicyChanged, AnonymousLinkCreated, or bulk FileCopied traffic from older corporate libraries.'
    ],
    scenario: [
      'Compromised account ops.mgr@contoso-demo.invalid triggered SiteCollectionCreated from 192.0.2.118, provisioning /sites/Billing-Docs-Portal outside approved naming standards. Within ten minutes, three .html lure files landed inside the new site alongside external sharing links. Rapid alerting deleted the shadow site before external targets clicked.'
    ],
    fieldTable: [
      ['Operation: SiteCollectionCreated', 'New SharePoint site collection provisioned', 'Unapproved names or creation from risky IPs'],
      ['SiteUrl', 'URL of newly created site', 'Impersonates IT, Billing, Portal, or Temp staging'],
      ['UserId', 'Creator receiving initial ownership', 'Non-admin creating shadow external hubs'],
      ['ClientIP', 'Origin IP triggering provisioning', 'Anomalous VPN or foreign ASN'],
      ['EventSource / Template', 'Provisioning path (Group, Team, Classic)', 'Direct API or automated bulk site spawning']
    ],
    comparisonTitle: 'Governed Site Provisioning vs. Shadow Site Creation',
    comparisonHeaders: ['Characteristic', 'Governed IT Workflow', 'Shadow / Staging Site'],
    comparisonRows: [
      ['Naming Format', 'Follows dept prefix and ticket ID', 'Generic Temp, Portal, Invoices, or Backup'],
      ['Creation Source', 'Approved provisioning app / admin', 'Ad-hoc user session from unusual IP'],
      ['First Activity', 'Structured library setup & owners', 'Immediate FileCopied or phishing HTML upload']
    ],
    jsonTitle: 'Sample SiteCollectionCreated AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-07T03:18:22Z",\n  "Operation": "SiteCollectionCreated",\n  "RecordType": 4,\n  "Workload": "SharePoint",\n  "UserId": "ops.mgr@contoso-demo.invalid",\n  "ClientIP": "192.0.2.118",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/Billing-Docs-Portal",\n  "EventSource": "SharePoint"\n}',
    jsonWalkthrough: [
      'A 03:18 UTC provisioning of Billing-Docs-Portal from an unapproved user session warrants immediate inspection of its uploaded files and sharing links.',
      'Re-query FileUploaded and SharingPolicyChanged scoped to that exact SiteUrl.'
    ],
    commandTitle: 'Hunt New SharePoint Sites via PowerShell & KQL',
    commandSample: '# PowerShell export for newly provisioned sites\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations SiteCollectionCreated -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_NewSites.csv -NoTypeInformation\n\n// Sentinel KQL shadow site monitoring\nOfficeActivity\n| where Operation == "SiteCollectionCreated"\n| project TimeGenerated, UserId, ClientIP, SiteUrl\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Shadow Site Creation Alert',
    commandOutputSample: 'TimeGenerated        UserId                         ClientIP      SiteUrl\n-------------        ------                         --------      -------\n2026-12-07T03:18:22Z ops.mgr@contoso-demo.invalid   192.0.2.118   https://contoso-demo.sharepoint.com/sites/Billing-Docs-Portal',
    triageSteps: [
      'Confirm whether the new SiteUrl matches an approved IT ticket or Microsoft 365 Group creation.',
      'Audit all FileUploaded, FileCopied, and external sharing events targeting the newly provisioned site.',
      'Check Entra sign-in logs for the creator UserId and ClientIP to rule out session hijack.',
      'Lock or remove unauthorized shadow sites after preserving audit evidence, and consider restricting self-service site creation.'
    ],
    verificationChecklist: [
      'New SiteUrl verified as authorized or locked pending deletion.',
      'No phishing payloads or copied corporate files left inside the site.',
      'Self-service SharePoint site creation governance reviewed.'
    ],
    pitfalls: [
      'Every new Microsoft Team also provisions a backing SharePoint site collection—correlate SiteCollectionCreated with Teams TeamCreated to prevent duplicate triage noise.',
      'Provisioning a site automatically applies default tenant sharing settings, so verify global defaults stay locked down.'
    ],
    faqs: [
      { q: 'Can regular employees create SharePoint sites?', a: 'Yes, if self-service site or Microsoft 365 Group creation stays enabled by default in the tenant.' },
      { q: 'Why do attackers care about creating a new SharePoint site?', a: 'New sites sit outside static department monitoring, carry fresh ownership rights, and provide clean URLs matching corporate branding.' },
      { q: 'Does deleting a shadow site delete its Purview audit history?', a: 'No, UAL retains creation, upload, and sharing records regardless of site deletion.' }
    ]
  },
  {
    slug: 'sitecollectionadminadded-escalation-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'SiteCollectionAdminAdded Escalation Hunt',
    title: 'SiteCollectionAdminAdded: Hunting SharePoint Privilege Escalation',
    description: 'Catch stealthy admin privilege escalation inside SharePoint and OneDrive by alerting on SiteCollectionAdminAdded and secondary site owners.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'SiteCollectionAdminAdded SharePoint',
    mitreId: 'T1098',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'SiteCollectionAdminAdded logs under Purview RecordType 4 whenever an account—or a SharePoint Administrator—receives full Site Collection Administrator authority over a SharePoint site or another employee OneDrive. Defenders treat unexpected occurrences as critical privilege escalation because Site Collection Admins bypass library permissions, export entire repositories, and permanently empty second-stage Recycle Bins.',
    intro: [
      'In Microsoft 365, tenant-wide SharePoint Administrators do not directly read everyone OneDrive by default—they must first add themselves as a Site Collection Administrator on the target personal site. That exact step emits SiteCollectionAdminAdded.',
      'When attackers compromise a SharePoint Admin or Global Admin, quietly granting Site Collection Admin rights onto executive OneDrive URLs or Legal sites unlocks silent broad reading without touching Entra Global Role memberships.'
    ],
    deepDive: [
      'Inspect UserId (the actor granting admin rights), TargetUserOrGroupName (the recipient gaining full site control), and SiteUrl (watch /personal/ executive OneDrives plus HR, Finance, and Legal sites). Also alert when an administrator adds themselves, or adds a low-privilege service principal or freshly compromised user, and correlate directly with AuditVane AV-011.'
    ],
    scenario: [
      'Compromised helpdesk-tier SharePoint Admin hd.admin@contoso-demo.invalid ran SiteCollectionAdminAdded from 198.51.100.121 to add itself onto the CEO OneDrive /personal/ceo_contoso. Two minutes later FileDownloaded fired against board minutes. Immediate alerting caught the cross-user OneDrive takeover before further sites were escalated.'
    ],
    fieldTable: [
      ['Operation: SiteCollectionAdminAdded', 'Full site collection admin granted', 'Any grant onto executive OneDrive or Legal sites'],
      ['TargetUserOrGroupName', 'Account receiving full control', 'Self-addition, service account, or non-owner'],
      ['UserId', 'Admin granting the privilege', 'Check Entra sign-in risk and PIM ticket'],
      ['SiteUrl', 'Target site or personal OneDrive URL', '/personal/ executive URLs are highest priority'],
      ['ClientIP', 'Origin IP executing grant', 'Unexpected external or unmanaged network']
    ],
    comparisonTitle: 'Routine Support Access vs. Covert OneDrive/Site Escalation',
    comparisonHeaders: ['Attribute', 'Approved Support Ticket', 'Malicious Escalation'],
    comparisonRows: [
      ['Ticket Trail', 'Documented owner approval & expiry', 'Zero ticket; off-hours action'],
      ['Target Scope', 'Single requested project library', 'Executive OneDrives, HR, Legal, Security'],
      ['Subsequent Events', 'Targeted restore or permission fix', 'Mass FileDownloaded or stage-two purge']
    ],
    jsonTitle: 'Sample SiteCollectionAdminAdded AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-07T02:09:44Z",\n  "Operation": "SiteCollectionAdminAdded",\n  "RecordType": 4,\n  "Workload": "SharePoint",\n  "UserId": "hd.admin@contoso-demo.invalid",\n  "ClientIP": "198.51.100.121",\n  "SiteUrl": "https://contoso-demo-my.sharepoint.com/personal/ceo_contoso",\n  "TargetUserOrGroupName": "hd.admin@contoso-demo.invalid"\n}',
    jsonWalkthrough: [
      'Self-assignment onto /personal/ceo_contoso at 02:09 UTC immediately signals an unauthorized privilege escalation into an executive OneDrive.',
      'Query FileAccessed and FileDownloaded against that exact OneDrive URL immediately after 02:09:44Z.'
    ],
    commandTitle: 'Alert on SiteCollectionAdminAdded via PowerShell & KQL',
    commandSample: '# PowerShell export for site admin escalations\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations SiteCollectionAdminAdded,SiteCollectionAdminRemoved `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_SiteAdminChanges.csv -NoTypeInformation\n\n// Sentinel KQL privilege escalation into sites or OneDrive\nOfficeActivity\n| where Operation == "SiteCollectionAdminAdded"\n| project TimeGenerated, UserId, TargetUserOrGroupName, SiteUrl, ClientIP\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Escalation Alert Output',
    commandOutputSample: 'TimeGenerated        UserId                        TargetUserOrGroupName         SiteUrl\n-------------        ------                        ---------------------         -------\n2026-12-07T02:09:44Z hd.admin@contoso-demo.invalid hd.admin@contoso-demo.invalid https://contoso-demo-my.sharepoint.com/personal/ceo_contoso',
    triageSteps: [
      'Verify an active approved change ticket exists for every SiteCollectionAdminAdded event.',
      'Immediately investigate FileAccessed, FileDownloaded, and FileDeletedSecondStageRecycleBin events after the grant timestamp.',
      'Remove unauthorized Site Collection Administrator assignments and confirm SiteCollectionAdminRemoved logs cleanly.',
      'Revoke Entra sessions for compromised admin accounts and review PIM activation requirements.'
    ],
    verificationChecklist: [
      'Unauthorized site collection admin removed and verified.',
      'Target site or OneDrive audited for reads, downloads, and purges during escalation.',
      'SharePoint Admin role assigned strictly via PIM with approval workflows.'
    ],
    pitfalls: [
      'Remember to remove temporary support admin grants after offboarding restores or migrations—stale Site Collection Admins remain persistent bypass doors.',
      'Adding a group as Site Collection Admin also unlocks full access for every member inside that group silently.'
    ],
    faqs: [
      { q: 'Can a SharePoint Admin silently browse an employee OneDrive?', a: 'No, they must add themselves as Site Collection Admin first, generating SiteCollectionAdminAdded in Purview UAL.' },
      { q: 'Why does AuditVane pair this with AV-012?', a: 'Site Collection Admins control the second-stage Recycle Bin, enabling permanent purging right after exfiltration.' },
      { q: 'What is the best preventive control?', a: 'Put SharePoint Administrator behind Entra PIM requiring justification, MFA, and approval, plus real-time alerts on /personal/ grants.' }
    ]
  },
  {
    slug: 'accessrequestapproved-sharepoint-audit-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'AccessRequestApproved Social Engineering',
    title: 'AccessRequestApproved: Catching Social-Engineered SharePoint Approvals',
    description: 'Detect approval-fatigue and unauthorized permission expansion by auditing AccessRequestApproved events across sensitive SharePoint sites.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'AccessRequestApproved SharePoint audit',
    mitreId: 'T1078',
    relatedRules: ['AV-010'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'AccessRequestApproved fires in Purview SharePoint sharing logs whenever a site owner approves a user or guest request to access a restricted site, folder, or document. Attackers and curious insiders exploit owner approval fatigue with plausible project notes to gain legitimate read/write permissions—making AccessRequestApproved essential for spotting unauthorized horizontal access expansion.',
    intro: [
      'Not every permission bypass relies on stealing an admin password. Employees and compromised accounts routinely click "Request access" on restricted Finance, M&A, or Engineering links, adding a convincing line like "Need this for Friday review."',
      'Busy site owners approve dozens of emails each week without checking HR rosters. Auditing AccessRequestApproved uncovers those quietly blessed horizontal jumps.'
    ],
    deepDive: [
      'Examine UserId (the approving owner), TargetUserOrGroupName (who gained access), and ObjectId (the sensitive library unlocked). Pay extra attention when a single requester accumulates rapid approvals across unrelated departments, or when an external #EXT# guest gains entry through a forwarded request email.'
    ],
    scenario: [
      'A compromised marketing account submitted access requests to four restricted executive sites saying "Board review prep." One busy owner clicked Approve on /sites/Finance-Board, emitting AccessRequestApproved from 192.0.2.64. Audit review caught the unexpected Marketing-to-Finance approval and revoked membership before downloads started.'
    ],
    fieldTable: [
      ['Operation: AccessRequestApproved', 'Site owner approved pending access request', 'Cross-department or guest approvals on sensitive sites'],
      ['TargetUserOrGroupName', 'User or guest granted access', 'Compromised, contractor, or external #EXT# identity'],
      ['UserId', 'Owner approving the request', 'Verify approval intent out-of-band'],
      ['ObjectId', 'Site, folder, or document unlocked', 'Restricted HR, Finance, Legal, or Board URLs'],
      ['ClientIP', 'Approver IP address', 'Confirm approver itself was not compromised']
    ],
    comparisonTitle: 'Valid Onboarding Approval vs. Approval-Fatigue Bypass',
    comparisonHeaders: ['Factor', 'Expected Team Onboarding', 'Social-Engineered Approval'],
    comparisonRows: [
      ['Requester Role', 'New hire inside owning department', 'Unrelated dept, contractor, or guest'],
      ['Request Volume', 'Single targeted folder', 'Multiple unrelated restricted sites'],
      ['Verification', 'Confirmed in ticket or manager chat', 'Blind email click without ticket']
    ],
    jsonTitle: 'Sample AccessRequestApproved AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-08T14:52:10Z",\n  "Operation": "AccessRequestApproved",\n  "RecordType": 14,\n  "Workload": "SharePoint",\n  "UserId": "board.owner@contoso-demo.invalid",\n  "ClientIP": "192.0.2.64",\n  "ObjectId": "https://contoso-demo.sharepoint.com/sites/Finance-Board",\n  "TargetUserOrGroupName": "mktg.temp@contoso-demo.invalid"\n}',
    jsonWalkthrough: [
      'Checking TargetUserOrGroupName (mktg.temp@contoso-demo.invalid) against Finance-Board immediately highlights a cross-department anomaly.',
      'Re-check FileAccessed and FileDownloaded for mktg.temp@contoso-demo.invalid after 14:52:10Z.'
    ],
    commandTitle: 'Audit Unexpected AccessRequestApproved Grants in KQL',
    commandSample: '# PowerShell export for approved access requests\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations AccessRequestApproved -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_AccessApproved.csv -NoTypeInformation\n\n// Sentinel KQL external or sensitive site approvals\nOfficeActivity\n| where Operation == "AccessRequestApproved"\n| where OfficeObjectId has_any ("Board","Finance","HR","Legal","Security") or TargetUserOrGroupName has "#EXT#"\n| project TimeGenerated, Approver=UserId, Requester=TargetUserOrGroupName, OfficeObjectId',
    commandOutputTitle: 'Sample Sensitive Site Approval Output',
    commandOutputSample: 'TimeGenerated        Approver                           Requester                        OfficeObjectId\n-------------        --------                           ---------                        --------------\n2026-12-08T14:52:10Z board.owner@contoso-demo.invalid   mktg.temp@contoso-demo.invalid   .../sites/Finance-Board',
    triageSteps: [
      'Review approved access requests touching executive, Finance, HR, Legal, or Security sites.',
      'Verify requester business justification directly with the site owner via verified chat or ticketing.',
      'Revoke unapproved access grants immediately and audit interim reads or downloads.',
      'Disable ad-hoc Access Requests on sensitive libraries, forcing formal IAM ticket approvals instead.'
    ],
    verificationChecklist: [
      'Unauthorized cross-department or guest approval revoked.',
      'Interim document access reviewed for the approved requester.',
      'High-sensitivity sites shifted off email-based access requests to IAM workflows.'
    ],
    pitfalls: [
      'If an attacker controls the site owner account itself, they can approve their own secondary guest request silently—always inspect ClientIP similarity between requester and approver.',
      'Access request emails can also act as internal phishing lures when messages contain crafted justification text.'
    ],
    faqs: [
      { q: 'Can I turn off email Access Requests on confidential SharePoint sites?', a: 'Yes, under Site Permissions -> Change how members can share -> uncheck Allow access requests on high-sensitivity sites.' },
      { q: 'Does AccessRequestApproved tell me who asked for access?', a: 'Yes, TargetUserOrGroupName records the recipient who received the approved permission grant.' },
      { q: 'Why watch AccessRequestApproved alongside FileAccessed?', a: 'It proves how an unauthorized account gained legitimate ACLs before subsequent reading looked normal.' }
    ]
  },
  {
    slug: 'searchqueryinitiatedsharepoint-keyword-recon',
    layoutVariant: 'hunting',
    seoTitle: 'SearchQueryInitiatedSharePoint Recon Hunt',
    title: 'SearchQueryInitiatedSharePoint: Hunting Keyword Recon in SharePoint UAL',
    description: 'Detect attackers and insiders searching for passwords, wire instructions, and payroll spreadsheets via SearchQueryInitiatedSharePoint and QueryText.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'SearchQueryInitiatedSharePoint keyword recon',
    mitreId: 'T1083',
    relatedRules: ['AV-007', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'SearchQueryInitiatedSharePoint records search terms typed into SharePoint Online and OneDrive under Purview audit telemetry, exposing the exact QueryText field. AuditVane rule AV-007 flags searches targeting wire, invoice, bank, ACH, password, MFA, or payroll terms—catching reconnaissance right after session hijack or ahead of insider departure before bulk file downloads occur.',
    intro: [
      'Nobody manually browses ten thousand corporate folders during an active intrusion. Both business email compromise attackers and departing insiders head straight to the SharePoint search bar and type high-value keywords: password, invoice, bank, wire, SSN, payroll, or recovery.',
      'Purview captures those exact typed queries in QueryText, turning search logs into one of the highest-signal early-warning detections in Microsoft 365.'
    ],
    deepDive: [
      'Focus on QueryText normalized to lowercase across bursts of distinct sensitive keywords inside a 15-minute window. Notice how attackers frequently issue identical searches in Exchange (SearchQueryInitiatedExchange) and SharePoint (SearchQueryInitiatedSharePoint) sequentially. Combining AV-007 keyword hits with subsequent FilePreviewed and FileDownloaded entries establishes clear investigative intent.'
    ],
    scenario: [
      'Twelve minutes after a risky Entra sign-in from 203.0.113.112, hijacked account it.tech@contoso-demo.invalid ran SearchQueryInitiatedSharePoint for password, vpn key, wire, and payroll back to back. AuditVane AV-007 flagged the keyword cluster immediately—letting SOC revoke the stolen token before sensitive credentials were downloaded.'
    ],
    fieldTable: [
      ['Operation: SearchQueryInitiatedSharePoint', 'User submitted search inside SharePoint/OneDrive', 'Clusters of credential or financial keywords'],
      ['QueryText', 'Exact search phrase executed', 'password, wire, invoice, ACH, IBAN, MFA, payroll'],
      ['UserId', 'Account executing search', 'Non-finance/non-IT staff probing secrets'],
      ['ClientIP', 'Origin IP of search session', 'VPN, foreign ASN, or risky Entra sign-in IP'],
      ['SiteUrl / SourceId', 'Search scope queried', 'Tenant-wide discovery sweeps']
    ],
    comparisonTitle: 'Routine Search vs. Attacker Keyword Reconnaissance',
    comparisonHeaders: ['Factor', 'Routine Search', 'Reconnaissance Burst'],
    comparisonRows: [
      ['Keywords', 'Project names, colleagues, templates', 'password, secret, wire, bank, SSN, payroll'],
      ['Sequence', '1 to 2 isolated queries', 'Rapid chain of 4+ distinct sensitive terms'],
      ['Timing', 'Business hours aligned to role', 'Immediately following anomalous Entra login']
    ],
    jsonTitle: 'Sample SearchQueryInitiatedSharePoint Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-08T01:44:29Z",\n  "Operation": "SearchQueryInitiatedSharePoint",\n  "RecordType": 4,\n  "Workload": "SharePoint",\n  "UserId": "it.tech@contoso-demo.invalid",\n  "ClientIP": "203.0.113.112",\n  "QueryText": "vpn recovery password"\n}',
    jsonWalkthrough: [
      'QueryText ("vpn recovery password") paired with a 01:44 UTC timestamp exposes credential-hunting behavior in plain text.',
      'Check Exchange search logs in the same 10-minute window to see if the attacker swept Outlook simultaneously.'
    ],
    commandTitle: 'Hunt Sensitive QueryText Terms via PowerShell & KQL',
    commandSample: '# PowerShell export for SharePoint search recon\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) `\n  -Operations SearchQueryInitiatedSharePoint -SessionId ([guid]::NewGuid()) `\n  -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_SearchRecon.csv -NoTypeInformation\n\n// Sentinel KQL keyword recon detection\nOfficeActivity\n| where Operation == "SearchQueryInitiatedSharePoint"\n| where QueryText has_any ("password","passwd","wire","invoice","iban","ach","bank","payroll","ssn","mfa","recovery")\n| project TimeGenerated, UserId, ClientIP, QueryText\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Sensitive Keyword Recon Hits',
    commandOutputSample: 'TimeGenerated        UserId                          ClientIP       QueryText\n-------------        ------                          --------       ---------\n2026-12-08T01:44:29Z it.tech@contoso-demo.invalid    203.0.113.112  vpn recovery password',
    triageSteps: [
      'Load exported CSV logs into AuditVane to surface automatic AV-007 alerts for sensitive QueryText terms.',
      'Inspect Entra sign-in risk and ClientIP history immediately before the search burst.',
      'Pivot forward 60 minutes for FilePreviewed, FileAccessed, and FileDownloaded events proving which hits were clicked.',
      'Revoke refresh tokens and reset credentials if credential hunting or BEC takeover is verified.'
    ],
    verificationChecklist: [
      'Every sensitive QueryText cluster linked to an authorized task or confirmed incident.',
      'Follow-on file reads and downloads inventoried.',
      'Exposed credential files rotated if searched and opened.'
    ],
    pitfalls: [
      'Security analysts and HR staff legitimately search words like password policy or payroll calendar—correlate against department role and Entra IP risk before escalating.',
      'Audit event coverage varies slightly across Purview Audit Standard vs. Premium; verify SearchQueryInitiatedSharePoint flows in your tenant test run.'
    ],
    faqs: [
      { q: 'Does AuditVane flag SearchQueryInitiatedSharePoint automatically?', a: 'Yes, rule AV-007 flags sensitive keyword searches across both Exchange and SharePoint.' },
      { q: 'Why search logs before downloads?', a: 'Keyword recon catches intruders minutes earlier, often while they are still discovering where high-value assets sit.' },
      { q: 'What follow-up log proves someone opened a search result?', a: 'Pivot immediately to FilePreviewed, FileAccessed, and FileDownloaded for the same UserId and timestamp window.' }
    ]
  },
  {
    slug: 'listitemcreated-deleted-sharepoint-audit',
    layoutVariant: 'reference',
    seoTitle: 'ListItemCreated & Deleted SP Lists Audit',
    title: 'ListItemCreated & ListItemDeleted: Auditing SharePoint List Tampering',
    description: 'Monitor structured business data stored inside SharePoint Lists by hunting ListItemCreated, ListItemUpdated, and ListItemDeleted audit records.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'ListItemCreated ListItemDeleted SharePoint',
    mitreId: 'T1565',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'SharePoint Lists store vendor rosters, IT approvals, incident logs, and asset trackers rather than Office documents—so file-only alerts completely ignore them. Auditing ListItemCreated and ListItemDeleted under Purview RecordType 36/6 tracks unauthorized row insertions, rogue approval entries, and mass list wipes across operational databases powering Power Apps and Power Automate.',
    intro: [
      'Many organizations run critical back-office workflows directly on SharePoint Lists behind Power Apps forms—tracking vendor onboarding, firewall change tickets, purchase approvals, and customer intake records.',
      'Monitoring strictly FileModified and FileDeleted leaves all of those structured database rows completely unguarded against silent row insertion, alteration, or bulk wiping.'
    ],
    deepDive: [
      'Inspect ListId, ListItemUniqueId, SiteUrl, and SourceRelativeUrl alongside ItemType set to ListItem. Alert on mass ListItemDeleted bursts removing dozens of rows in minutes, and monitor high-risk operational lists (such as Approved Vendors or Firewall Exceptions) for unauthorized ListItemCreated entries outside normal Power Automate service accounts.'
    ],
    scenario: [
      'A compromised finance contractor issued ListItemCreated inside /sites/AP-Tracker/Lists/ApprovedVendors from 198.51.100.175, inserting a bogus vendor bank record while deleting two audit-trail rows via ListItemDeleted. List-level monitoring surfaced the tampering immediately before the weekly ERP sync consumed the list.'
    ],
    fieldTable: [
      ['Operation: ListItemCreated', 'New row added to a SharePoint List', 'Direct insert bypassing Power Apps/approval flow'],
      ['Operation: ListItemDeleted', 'Row removed from a SharePoint List', 'Burst deletes wiping tracking or log history'],
      ['ListId', 'Unique GUID of target SharePoint List', 'Pinpoints critical vendor or approval lists'],
      ['ListItemUniqueId', 'GUID of exact row created or deleted', 'Correlate row lifecycle across audit exports'],
      ['SiteUrl / SourceRelativeUrl', 'Site and list path', 'Separates operational DB lists from sandbox lists']
    ],
    comparisonTitle: 'Document Library Events vs. SharePoint List Events',
    comparisonHeaders: ['Dimension', 'Document Libraries', 'SharePoint Lists'],
    comparisonRows: [
      ['Core Content', '.docx, .xlsx, .pdf files', 'Structured rows backing apps & workflows'],
      ['Create / Delete Ops', 'FileUploaded / FileDeleted', 'ListItemCreated / ListItemDeleted'],
      ['Typical Blind Spot', 'Well-monitored by DLP/AV-010', 'Frequently ignored by file-only SOC alerts']
    ],
    jsonTitle: 'Sample ListItemDeleted AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-09T15:31:07Z",\n  "Operation": "ListItemDeleted",\n  "RecordType": 6,\n  "Workload": "SharePoint",\n  "UserId": "ap.contractor@contoso-demo.invalid",\n  "ClientIP": "198.51.100.175",\n  "SiteUrl": "https://contoso-demo.sharepoint.com/sites/AP-Tracker",\n  "SourceRelativeUrl": "Lists/ApprovedVendors",\n  "ListId": "11223344-0000-4000-8000-aabbccddeeff",\n  "ItemType": "ListItem"\n}',
    jsonWalkthrough: [
      'Notice ItemType is ListItem and SourceRelativeUrl points to Lists/ApprovedVendors—meaning document-filename queries would skip this record.',
      'Query ListId 11223344-0000-4000-8000-aabbccddeeff to review every row change inside that vendor tracker.'
    ],
    commandTitle: 'Hunt SharePoint List Row Changes via PowerShell & KQL',
    commandSample: '# PowerShell export for SharePoint List modifications\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations ListItemCreated,ListItemUpdated,ListItemDeleted `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\SPO_ListItems.csv -NoTypeInformation\n\n// Sentinel KQL mass list-row deletion alert\nOfficeActivity\n| where Operation in ("ListItemCreated","ListItemDeleted")\n| summarize Created=countif(Operation=="ListItemCreated"), Deleted=countif(Operation=="ListItemDeleted") by UserId, SiteUrl, SourceRelativeUrl, bin(TimeGenerated, 15m)\n| where Deleted >= 15',
    commandOutputTitle: 'Sample List Tampering Alert Output',
    commandOutputSample: 'UserId                              SiteUrl                                          SourceRelativeUrl     Created Deleted\n------                              -------                                          -----------------     ------- -------\nap.contractor@contoso-demo.invalid  https://contoso-demo.sharepoint.com/sites/AP-Tracker Lists/ApprovedVendors 1       18',
    triageSteps: [
      'Map critical SharePoint Lists backing Finance, Vendor, HR, or Security Power Apps by ListId.',
      'Export ListItemCreated, ListItemUpdated, and ListItemDeleted for those target lists.',
      'Compare inserting/deleting UserIds against approved workflow service accounts.',
      'Recover deleted rows from the site Recycle Bin and lock direct list editing behind Power Apps service permissions.'
    ],
    verificationChecklist: [
      'Critical business SharePoint Lists inventoried by ListId.',
      'Unauthorized row inserts and deletions restored or corrected.',
      'Direct user edit permissions tightened where workflows expect API-only updates.'
    ],
    pitfalls: [
      'Purview UAL logs that a list item changed without always capturing every custom column old-vs-new field value—enable SharePoint list item versioning for column-level diffs.',
      'High-volume Power Automate lists generate constant legitimate ListItemCreated traffic; baseline service-account automation first.'
    ],
    faqs: [
      { q: 'Do file-upload alerts catch tampering inside SharePoint Lists?', a: 'No. Lists use ListItemCreated, ListItemUpdated, and ListItemDeleted with ItemType set to ListItem.' },
      { q: 'Can deleted SharePoint List items be restored?', a: 'Yes, deleted list rows generally move into the SharePoint Recycle Bin unless permanently purged.' },
      { q: 'How can I protect critical Approved Vendor lists?', a: 'Restrict direct Contribute access, enable item versioning, and alert on any ListItemCreated or ListItemDeleted outside workflow accounts.' }
    ]
  },
  {
    slug: 'sharepoint-sites-selected-vs-fullcontrol',
    layoutVariant: 'reference',
    seoTitle: 'SharePoint Sites.Selected Least-Privilege',
    title: 'SharePoint Sites.Selected vs. Sites.FullControl.All: Audit & Hardening',
    description: 'Eliminate tenant-wide SharePoint blast radius by auditing Graph app permissions and migrating from Sites.FullControl.All to Sites.Selected.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'SharePoint Sites.Selected audit',
    mitreId: 'T1528',
    relatedRules: ['AV-005', 'AV-010'],
    readTime: '8 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'Application permissions like Sites.FullControl.All and Sites.ReadWrite.All grant an OAuth app or automation script complete access to every SharePoint site and OneDrive inside a tenant. Auditing Entra ID app role assignments and migrating integrations to Sites.Selected restricts compromised credentials strictly to explicitly allowlisted site collections, slashing cloud blast radius dramatically.',
    intro: [
      'A single internal migration script, reporting connector, or vendor backup tool frequently requests Sites.Read.All or Sites.FullControl.All during onboarding. Admins approve it once, and years later that service principal still holds silent read-everything keys across Board, HR, Legal, and Finance libraries.',
      'If the app secret leaks—or a third-party SaaS vendor suffers a breach—every document inside the tenant becomes reachable without MFA or user sign-in prompts.'
    ],
    deepDive: [
      'Audit Entra ID AuditLogs for Add app role assignment to service principal alongside SharePoint FileAccessedExtended AppAccessContext.ClientAppId telemetry. Any non-Microsoft application holding tenant-wide SharePoint Graph or SPO application scopes should be inventoried and evaluated for migration to Sites.Selected, where admins grant Read or Write roles strictly onto specific site IDs.'
    ],
    scenario: [
      'A security posture review flagged an internal invoicing connector holding Sites.ReadWrite.All across 480 sites when it only needed /sites/Invoices. Checking FileAccessedExtended confirmed the app touched /sites/Invoices exclusively, allowing safe migration to Sites.Selected with Write scope limited strictly to one site.'
    ],
    fieldTable: [
      ['Sites.FullControl.All', 'Full admin control across ALL sites & OneDrives', 'Critical blast radius if secret leaks'],
      ['Sites.ReadWrite.All', 'Read/write files across entire tenant', 'Excessive for single-library workflows'],
      ['Sites.Read.All', 'Read every SharePoint site & OneDrive', 'High data-exposure risk during vendor breach'],
      ['Sites.Selected', 'Zero access until granted per site ID', 'Recommended least-privilege application scope'],
      ['AppAccessContext.ClientAppId', 'Proves which sites an app actually touches', 'Guides safe rightsizing down to Sites.Selected']
    ],
    comparisonTitle: 'Tenant-Wide SharePoint App Scopes vs. Sites.Selected',
    comparisonHeaders: ['Permission Scope', 'Blast Radius', 'Governance Recommendation'],
    comparisonRows: [
      ['Sites.FullControl.All', 'Entire tenant (all sites + OneDrives)', 'Eliminate except approved backup/migration tools'],
      ['Sites.ReadWrite.All', 'All document contents tenant-wide', 'Replace with Sites.Selected per site'],
      ['Sites.Selected', 'Only explicitly granted Site IDs', 'Default standard for all new integrations']
    ],
    jsonTitle: 'Sample Entra App Role Assignment Audit Payload',
    jsonSample: '{\n  "activityDateTime": "2026-12-09T11:20:00Z",\n  "operationName": "Add app role assignment to service principal",\n  "initiatedBy": { "user": { "userPrincipalName": "app.admin@contoso-demo.invalid" } },\n  "targetResources": [\n    {\n      "displayName": "Invoice-Sync-DemoApp",\n      "modifiedProperties": [\n        { "displayName": "AppRole.Value", "newValue": "Sites.ReadWrite.All" }\n      ]\n    }\n  ]\n}',
    jsonWalkthrough: [
      'AuditLogs expose the exact AppRole.Value (Sites.ReadWrite.All) assigned to Invoice-Sync-DemoApp, which AuditVane AV-005 flags automatically.',
      'Cross-reference the app ClientAppId in SharePoint FileAccessedExtended to determine exact site usage prior to downgrading.'
    ],
    commandTitle: 'Audit App Role Grants for Broad SharePoint Permissions',
    commandSample: '# Microsoft Graph PowerShell: inspect SharePoint Graph app roles\n# (Requires AuditLog.Read.All & Application.Read.All)\nGet-MgServicePrincipal -All | Where-Object { $_.DisplayName -eq "Invoice-Sync-DemoApp" } |\n  ForEach-Object { Get-MgServicePrincipalAppRoleAssignment -ServicePrincipalId $_.Id }\n\n// Sentinel KQL alerting on broad SharePoint app role grants\nAuditLogs\n| where OperationName == "Add app role assignment to service principal"\n| where tostring(TargetResources) has_any ("Sites.FullControl.All","Sites.ReadWrite.All","Sites.Read.All")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources',
    commandOutputTitle: 'Sample Broad SharePoint App Permission Discovery',
    commandOutputSample: 'DisplayName            AppRoleValue          SitesActuallyAccessed\n-----------            ------------          ---------------------\nInvoice-Sync-DemoApp   Sites.ReadWrite.All   ["/sites/Invoices"]',
    triageSteps: [
      'Enumerate every Entra service principal holding Sites.FullControl.All, Sites.ReadWrite.All, or Sites.Read.All.',
      'Review FileAccessedExtended and FileModifiedExtended to confirm the minimal subset of sites each app actually uses.',
      'Assign Sites.Selected plus explicit site-level Read or Write grants to the required site collections.',
      'Remove the legacy tenant-wide application permission and test workflow continuity.'
    ],
    verificationChecklist: [
      'All tenant-wide SharePoint Graph apps inventoried with named owners.',
      'Single-site integrations migrated to Sites.Selected.',
      'Alerting enabled for new Sites.FullControl.All or Sites.ReadWrite.All grants via AV-005.'
    ],
    pitfalls: [
      'Removing Sites.ReadWrite.All before granting explicit per-site permissions under Sites.Selected immediately breaks production apps—stage the per-site grants first.',
      'Remember certificate/secret expiration hygiene too; least privilege paired with short-lived credentials gives strong defense in depth.'
    ],
    faqs: [
      { q: 'Does Sites.Selected stop an app from reading HR OneDrives?', a: 'Yes. Unless explicitly granted access to a specific site ID, Sites.Selected returns access denied everywhere else.' },
      { q: 'How does AuditVane help spot risky SharePoint OAuth grants?', a: 'Rule AV-005 flags app role assignments, OAuth consents, and new service principal credentials inside Entra audit exports.' },
      { q: 'Can Sites.Selected grant read-only vs read-write?', a: 'Yes, site-level grants let admins assign read, write, manage, or fullcontrol independently per site.' }
    ]
  },
  {
    slug: 'detecting-rclone-graph-exfil-onedrive-logs',
    layoutVariant: 'hunting',
    seoTitle: 'Detecting Rclone & Graph OneDrive Exfil',
    title: 'Detecting Automated Sync & Graph API Exfiltration in OneDrive Logs',
    description: 'Identify unauthorized automated bulk downloads against OneDrive and SharePoint using UserAgent anomalies, OAuth token clues, and burst analytics.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'automated OneDrive Graph exfil detection',
    mitreId: 'T1567',
    relatedRules: ['AV-003', 'AV-005', 'AV-010'],
    readTime: '8 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'Attackers and insiders bypass browser download warnings by pulling OneDrive and SharePoint libraries through unauthorized cloud-sync utilities or Microsoft Graph API scripts. Defenders detect this programmatically by hunting AuditVane AV-003 non-browser UserAgent strings, bursts of FileDownloaded or FileAccessedExtended events with AuthenticationType OAuth, and unfamiliar ClientAppId values operating outside managed device baselines.',
    intro: [
      'Downloading thousands of corporate files through a web browser is slow and triggers obvious ZIP alerts. Automated cloud-sync clients and custom Graph scripts fetch entire directory trees concurrently over HTTPS, blending visually with regular TLS traffic unless defenders inspect application telemetry.',
      'Fortunately, Microsoft Purview RecordType 6 logs expose rich client clues—UserAgent, AuthenticationType, IsManagedDevice, and AppAccessContext.ClientAppId—making automated collection far noisier than attackers assume.'
    ],
    deepDive: [
      'Build layered detection across three defensive pillars: first, flag non-standard HTTP/API UserAgent markers (matching AuditVane AV-003 patterns like python-requests, Go-http-client, curl, or sync utilities like rclone) paired with FileDownloaded bursts. Second, inspect FileAccessedExtended for unfamiliar third-party or personal ClientAppId registrations. Third, enforce Conditional Access App Control or device-compliance policies blocking unmanaged API downloads.'
    ],
    scenario: [
      'An insider authorized a third-party cloud sync tool on a personal laptop, triggering 612 FileDownloaded entries from 203.0.113.92 in twenty minutes with UserAgent carrying a non-browser Go HTTP library string and IsManagedDevice false. Correlating AV-003 and AV-010 caught the mass sync transfer and prompted immediate token revocation and OAuth app removal.'
    ],
    fieldTable: [
      ['UserAgent', 'HTTP client string reported on download', 'Non-browser markers (rclone, Go-http, python, curl)'],
      ['AppAccessContext.ClientAppId', 'Entra app ID driving Graph calls', 'Unapproved multi-tenant or self-registered app GUID'],
      ['AuthenticationType', 'Token type used for file transfer', 'OAuth token bursts outside Intune devices'],
      ['IsManagedDevice', 'Device compliance indicator', 'False across hundreds of high-rate transfers'],
      ['FileDownloaded volume', 'Transfer count per actor window', 'Sustained parallel pulls spanning deep folders']
    ],
    comparisonTitle: 'Corporate OneDrive Sync vs. Unauthorized Automated Pull',
    comparisonHeaders: ['Indicator', 'Approved Desktop Sync', 'Unauthorized Sync / API Exfil'],
    comparisonRows: [
      ['UserAgent / Client', 'Official OneDriveSyncClient', 'Generic HTTP lib or third-party sync utility'],
      ['Device State', 'IsManagedDevice true (Intune)', 'IsManagedDevice false / unmanaged PC'],
      ['ClientAppId', 'Known Microsoft first-party GUID', 'Unfamiliar third-party or custom OAuth app'],
      ['Rate Pattern', 'Steady incremental sync delta', 'Sudden flat sweep across full library']
    ],
    jsonTitle: 'Sample Automated OneDrive Download Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-10T22:14:06Z",\n  "Operation": "FileDownloaded",\n  "RecordType": 6,\n  "Workload": "OneDrive",\n  "UserId": "eng.user@contoso-demo.invalid",\n  "ClientIP": "203.0.113.92",\n  "AuthenticationType": "OAuth",\n  "IsManagedDevice": false,\n  "SourceFileName": "Customer-Schema-Backup.sql",\n  "UserAgent": "rclone/demo-ua-redacted"\n}',
    jsonWalkthrough: [
      'Even when a sync tool masquerades its UserAgent string, AuthenticationType OAuth plus IsManagedDevice false and high transfer velocity still trigger AV-010.',
      'Check Entra AuditLogs for the matching OAuth consent event to disable the underlying Enterprise Application completely.'
    ],
    commandTitle: 'Hunt Non-Browser OneDrive Download Bursts in KQL',
    commandSample: '// Sentinel KQL automated API / sync download hunt\nOfficeActivity\n| where Operation in ("FileDownloaded","FileSyncDownloadedFull")\n| where UserAgent has_any ("rclone","python","curl","go-http","node-fetch","powershell","postman") or IsManagedDevice == false\n| summarize Files=count(), DistinctFiles=dcount(SourceFileName), UAs=make_set(UserAgent, 3) by UserId, ClientIP, bin(TimeGenerated, 15m)\n| where Files >= 30\n| order by Files desc',
    commandOutputTitle: 'Sample Automated Transfer Alert',
    commandOutputSample: 'UserId                         ClientIP       Files DistinctFiles UAs\n------                         --------       ----- ------------- ---\neng.user@contoso-demo.invalid  203.0.113.92   612   612           ["rclone/demo-ua-redacted"]',
    triageSteps: [
      'Revoke the actor Entra refresh tokens immediately to cut off active OAuth access.',
      'Check Entra ID AuditLogs and Enterprise Applications for any newly consented sync app and disable or delete it.',
      'Export the full list of transferred SourceFileName entries from AuditVane for legal and DLP scoping.',
      'Restrict user OAuth consent tenant-wide (admin-consent workflow only) and enforce compliant-device access rules in Conditional Access.'
    ],
    verificationChecklist: [
      'Active OAuth tokens revoked and unauthorized Enterprise App disabled.',
      'Complete downloaded file inventory exported via AuditVane.',
      'User consent restrictions enabled to prevent future ad-hoc sync tools.'
    ],
    pitfalls: [
      'Some automated sync tools allow customizing the UserAgent header—never rely solely on UserAgent strings; combine velocity bursts, ClientAppId, and IsManagedDevice.',
      'Internal IT migration tools and backup agents legitimately drive Graph downloads; maintain a tight allowlist of approved service principals.'
    ],
    faqs: [
      { q: 'Can disabling user OAuth consent block unauthorized sync apps?', a: 'Yes, requiring admin consent stops non-admins from linking third-party sync utilities directly to OneDrive or SharePoint.' },
      { q: 'What if an attacker changes the UserAgent to look like Chrome?', a: 'Correlating unmanaged device flags, AppAccessContext.ClientAppId, and sustained parallel FileDownloaded volume still catches the transfer.' },
      { q: 'Which AuditVane rules cover this pattern?', a: 'Use AV-003 for programmatic UserAgents, AV-005 for illicit OAuth consent, and AV-010 for SharePoint/OneDrive download bursts.' }
    ]
  },
  {
    slug: 'teams-memberadded-external-guest-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'Teams MemberAdded External Guest Hunt',
    title: 'Microsoft Teams MemberAdded: Hunting Unauthorized External Guests',
    description: 'Detect unauthorized external guests and shadow participants added to Microsoft Teams chats or teams via RecordType 25 MemberAdded telemetry.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'Teams MemberAdded external guest audit',
    mitreId: 'T1098',
    relatedRules: ['AV-010', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'MemberAdded fires under Purview RecordType 25 (MicrosoftTeams) whenever a user or bot adds a participant to a Team or chat thread. Defenders hunt MemberAdded where ParticipantInfo.HasForeignTenantUsers equals true or Members lists an external guest UPN—catching silent invitations of personal accounts, competitors, or unvetted external helpdesk impersonators into confidential channels.',
    intro: [
      'Adding a single external email to an executive Microsoft Teams channel silently grants immediate visibility into channel messages, meeting chats, and the backing SharePoint document library.',
      'In Purview Unified Audit Logs, RecordType 25 captures those membership changes under MemberAdded—exposing both who was added and whether foreign Microsoft 365 tenants joined the conversation.'
    ],
    deepDive: [
      'Parse two nested JSON properties carefully: Members (holding the UPN/ID and Role of added users) and ParticipantInfo (recording HasForeignTenantUsers and ParticipatingTenantIds). Cross-reference newly added external tenant IDs against approved partner tenants and inspect concurrent SharePoint FileDownloaded records on the backing Team site.'
    ],
    scenario: [
      'An insider added consultant.shadow@partner-demo.invalid to the Product-Launch private team, generating MemberAdded with HasForeignTenantUsers true and a foreign ParticipatingTenantIds GUID from 192.0.2.144. Alerting flagged the non-allowlisted external tenant before launch specs uploaded to the channel were downloaded.'
    ],
    fieldTable: [
      ['Operation: MemberAdded', 'Participant added to Team or chat', 'External guest added to sensitive team'],
      ['TeamName', 'Name of affected Microsoft Team', 'Executive, HR, Finance, Legal, or M&A teams'],
      ['Members', 'List of added user UPNs and roles', 'Watch #EXT# or unfamiliar domain suffixes'],
      ['HasForeignTenantUsers', 'Boolean indicating cross-tenant user', 'True inside internal-only teams or chats'],
      ['ParticipatingTenantIds', 'Foreign Entra tenant GUIDs present', 'Unrecognized tenant GUID absent from allowlist']
    ],
    comparisonTitle: 'Approved Partner Guest vs. Unauthorized External Addition',
    comparisonHeaders: ['Check', 'Expected Vendor Channel', 'Suspicious Guest Entry'],
    comparisonRows: [
      ['Tenant GUID', 'Listed on approved partner list', 'Unknown trial or competitor tenant GUID'],
      ['Team Scope', 'Dedicated external-project Team', 'Internal executive, HR, or IT Support Team'],
      ['Timing', 'Onboarding ticket during work hours', 'After-hours or post-notice addition']
    ],
    jsonTitle: 'Sample Teams MemberAdded AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-10T18:12:41Z",\n  "Operation": "MemberAdded",\n  "RecordType": 25,\n  "Workload": "MicrosoftTeams",\n  "UserId": "pm.user@contoso-demo.invalid",\n  "TeamName": "Product-Launch",\n  "CommunicationType": "Team",\n  "Members": [{ "UPN": "consultant.shadow_partner-demo.invalid#EXT#@contoso-demo.onmicrosoft.com", "Role": "Guest" }],\n  "ParticipantInfo": {\n    "HasForeignTenantUsers": true,\n    "ParticipatingTenantIds": ["00000000-0000-4000-8000-123456789abc"]\n  }\n}',
    jsonWalkthrough: [
      'HasForeignTenantUsers true immediately flags cross-tenant participation without manually parsing every string inside Members.',
      'Check SharePoint FileAccessed and FileDownloaded on /sites/Product-Launch for the added guest UPN afterward.'
    ],
    commandTitle: 'Hunt Foreign Teams MemberAdded Events via PowerShell & KQL',
    commandSample: '# PowerShell export for Teams membership additions\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -RecordType MicrosoftTeams -Operations MemberAdded `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\Teams_MemberAdded.csv -NoTypeInformation\n\n// Sentinel KQL external guest additions in Teams\nOfficeActivity\n| where RecordType == "MicrosoftTeams" and Operation == "MemberAdded"\n| where tostring(Members) has "#EXT#" or tostring(AuditData) has "HasForeignTenantUsers"\n| project TimeGenerated, UserId, TeamName, Members\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Foreign Teams Guest Discovery',
    commandOutputSample: 'TimeGenerated        UserId                        TeamName        Members\n-------------        ------                        --------        -------\n2026-12-10T18:12:41Z pm.user@contoso-demo.invalid  Product-Launch  consultant.shadow_partner-demo.invalid#EXT#',
    triageSteps: [
      'Inspect TeamName, CommunicationType, Members, and ParticipatingTenantIds inside AuditVane.',
      'Verify whether the foreign domain or tenant GUID belongs to an approved vendor engagement.',
      'Check backing SharePoint site FileDownloaded logs for files read by the external guest.',
      'Remove unauthorized guests from the Team and lock guest invites behind sensitivity labels or Entra cross-tenant access policies.'
    ],
    verificationChecklist: [
      'Unauthorized external guest removed from Team and Entra B2B directory checked.',
      'Backing SharePoint site library reviewed for guest downloads.',
      'Cross-tenant access restrictions evaluated for unknown tenant GUIDs.'
    ],
    pitfalls: [
      'Adding a guest to a Team also grants access to historical channel posts and existing files inside the backing SharePoint library—not just future messages.',
      'One-on-one federated chats also emit MemberAdded with HasForeignTenantUsers true; filter by CommunicationType to separate chat invites from full Team additions.'
    ],
    faqs: [
      { q: 'Does adding a guest to Teams expose old channel files?', a: 'Yes, guests generally see prior channel conversations and files stored in the backing SharePoint channel folder.' },
      { q: 'Where can I restrict which external tenants join my Teams?', a: 'Use Entra ID Cross-Tenant Access Settings together with Teams External Access domain allowlists.' },
      { q: 'Does RecordType 25 capture the private text messages the guest read?', a: 'No, RecordType 25 tracks membership and metadata; message bodies require Purview eDiscovery Content Search.' }
    ]
  },
  {
    slug: 'teams-memberremoved-audit-log-forensics',
    layoutVariant: 'walkthrough',
    seoTitle: 'Teams MemberRemoved Cleanup Investigation',
    title: 'Teams MemberRemoved Forensics: Detecting Cleanup & Insider Expulsion',
    description: 'Investigate suspicious exits, cover-up removals, and security-team lockouts in Microsoft Teams using RecordType 25 MemberRemoved logs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'Teams MemberRemoved audit log',
    mitreId: 'T1070',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'MemberRemoved fires under Purview RecordType 25 whenever someone leaves or is kicked from a Microsoft Team or group chat. While routine during offboarding, unexpected removals warrant forensic review for two threats: insiders removing a temporary external guest right after sharing files, or rogue Team Owners ejecting SOC and compliance leads to block oversight.',
    intro: [
      'Watching only MemberAdded shows who arrived at the meeting; watching MemberRemoved reveals who abruptly disappeared—and who pushed them out.',
      'Rogue actors routinely expel colleagues or compliance stakeholders from private Teams before altering settings or deleting channels, hoping reduced membership buys time.'
    ],
    deepDive: [
      'Compare MemberRemoved against MemberAdded timestamps for the same TeamName and Members UPN. Short-lived guest visits under 24 hours warrant immediate inspection of SharePoint channel file downloads. Also flag any MemberRemoved removing an existing Team Owner, IT admin, or security contact executed by a recently promoted user.'
    ],
    scenario: [
      'Following a contentious project split, Team Owner eng.lead@contoso-demo.invalid removed both a compliance reviewer and an external collaborator in rapid MemberRemoved events from 198.51.100.55. Correlating back to MemberAdded showed the external guest had entered just two hours earlier and downloaded four design files.'
    ],
    fieldTable: [
      ['Operation: MemberRemoved', 'User left or was ejected from Team/chat', 'Removal of SOC/owner or short-lived guest'],
      ['TeamName', 'Team losing the participant', 'Executive, incident-response, or project teams'],
      ['UserId', 'Actor executing removal (or leaving user)', 'Check whether self-exit vs. forced removal'],
      ['Members', 'Account removed from roster', 'Guest cleanup or oversight account eviction'],
      ['ChatThreadId', 'Thread identifier for group chats', 'Joins directly to prior MemberAdded events']
    ],
    comparisonTitle: 'Routine Offboarding vs. Suspicious Removal',
    comparisonHeaders: ['Context', 'HR Offboarding Exit', 'Suspicious Eviction / Cleanup'],
    comparisonRows: [
      ['Initiating Actor', 'Automated IAM sync or IT admin', 'Non-admin Team Owner off-hours'],
      ['Removed Account', 'Terminated employee UPN', 'Active security reviewer or short-lived guest'],
      ['Preceding Event', 'Entra account disabled', 'Recent guest FileDownloaded or role change']
    ],
    jsonTitle: 'Sample Teams MemberRemoved AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-11T21:08:19Z",\n  "Operation": "MemberRemoved",\n  "RecordType": 25,\n  "Workload": "MicrosoftTeams",\n  "UserId": "eng.lead@contoso-demo.invalid",\n  "TeamName": "Design-Core",\n  "CommunicationType": "Team",\n  "Members": [{ "UPN": "tmp.guest_partner-demo.invalid#EXT#@contoso-demo.onmicrosoft.com", "Role": "Guest" }]\n}',
    jsonWalkthrough: [
      'Always differentiate self-leaving (UserId matches Members UPN) from forced eviction where another owner removes the user.',
      'Query MemberAdded and SharePoint FileDownloaded for tmp.guest_partner-demo.invalid#EXT# across the preceding day.'
    ],
    commandTitle: 'Correlate Short-Lived Teams Guests via KQL',
    commandSample: '// Sentinel KQL Teams guest add/remove window\nOfficeActivity\n| where RecordType == "MicrosoftTeams" and Operation in ("MemberAdded","MemberRemoved")\n| project TimeGenerated, Operation, UserId, TeamName, Members=tostring(Members)\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Teams Membership Removal Row',
    commandOutputSample: 'TimeGenerated        Operation     UserId                        TeamName     Members\n-------------        ---------     ------                        --------     -------\n2026-12-11T21:08:19Z eng.lead@contoso-demo.invalid Design-Core  tmp.guest_partner-demo.invalid#EXT#',
    triageSteps: [
      'Confirm whether the removed member exited voluntarily or was forcibly dropped by an owner.',
      'For removed external guests, measure total membership duration from MemberAdded to MemberRemoved.',
      'Check SharePoint downloads and Teams messages/files activity during the active membership window.',
      'Verify unauthorized evictions of compliance or security staff and restore proper oversight ownership.'
    ],
    verificationChecklist: [
      'Forced removals of owners or security staff verified against tickets.',
      'Short-lived external guests checked for file downloads during tenure.',
      'Orphaned Teams checked to ensure at least two active Owners remain.'
    ],
    pitfalls: [
      'Automated Microsoft 365 Group dynamic membership updates trigger MemberRemoved without malicious intent—confirm whether UserId is a user or system sync service.',
      'Removing a guest from a Team removes future access only; historical files already pulled remain outside Microsoft 365.'
    ],
    faqs: [
      { q: 'Can a Team Owner remove another Team Owner?', a: 'Yes, which is why alerting on owner removals inside sensitive Teams stops covert lockouts.' },
      { q: 'Why investigate a guest who was already removed?', a: 'Short guest visits frequently hide hit-and-run downloads from the Team backing SharePoint folder.' },
      { q: 'Does MemberRemoved delete the user messages?', a: 'No, existing messages stay preserved in chat history subject to Teams retention policies.' }
    ]
  },
  {
    slug: 'teams-memberrolechanged-owner-escalation',
    layoutVariant: 'hunting',
    seoTitle: 'Teams MemberRoleChanged Owner Escalation',
    title: 'Teams MemberRoleChanged: Hunting Unauthorized Owner Escalation',
    description: 'Catch Team Owner privilege escalations—unlocking app installs, guest invites, and channel deletions—via RecordType 25 MemberRoleChanged logs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'Teams MemberRoleChanged owner escalation',
    mitreId: 'T1098',
    relatedRules: ['AV-011'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'MemberRoleChanged fires in Purview RecordType 25 whenever a Microsoft Teams member is promoted to Owner or demoted to Member. Promoting a compromised or unauthorized user to Team Owner unlocks silent bot installations, external guest additions, policy overrides, and full Team deletion—making MemberRoleChanged a high-signal lateral privilege-escalation alert.',
    intro: [
      'Inside Microsoft Teams, moving from Member to Owner transforms ordinary collaboration rights into mini-administrator control over the entire workspace and its backing Microsoft 365 Group and SharePoint site.',
      'Attack chains targeting Teams routinely elevate a foothold account to Owner right before installing malicious bots, widening guest sharing, or deleting channels to erase evidence.'
    ],
    deepDive: [
      'Inspect Members for Role transitions into Owner (value 1 or Owner string depending on schema version). Alert immediately when an external guest account ever receives Owner status, or when an ordinary user gets elevated inside high-value Executive, Security, or IT Teams without an accompanying change ticket.'
    ],
    scenario: [
      'A compromised project account received MemberRoleChanged elevating its role to Owner inside /IT-SecOps at 00:54 UTC from an admin session on 203.0.113.149. Six minutes later it attempted BotAddedToTeam and TeamSettingChanged—stopped quickly when owner-escalation alerting paged on-call SOC.'
    ],
    fieldTable: [
      ['Operation: MemberRoleChanged', 'Team role promoted or demoted', 'Promotion into Owner role off-hours'],
      ['TeamName', 'Affected Microsoft Team', 'IT, Security, Finance, Legal, or Executive'],
      ['UserId', 'Owner or admin granting promotion', 'Check Entra sign-in risk for promoter'],
      ['Members', 'Target account and new role value', 'Role changed to Owner (or guest promoted)'],
      ['CommunicationType', 'Workspace scope (Team)', 'Confirms full Microsoft 365 Group impact']
    ],
    comparisonTitle: 'Routine Co-Owner Backup vs. Malicious Escalation',
    comparisonHeaders: ['Factor', 'Planned Co-Owner Handoff', 'Suspicious Owner Escalation'],
    comparisonRows: [
      ['Target Identity', 'Senior internal teammate', 'External guest, contractor, or risky account'],
      ['Context', 'Preceded by leaving owner notice', 'Sudden after-hours promotion'],
      ['Next Action', 'Normal roster management', 'AppInstalled, BotAddedToTeam, or TeamDeleted']
    ],
    jsonTitle: 'Sample Teams MemberRoleChanged AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-11T00:54:12Z",\n  "Operation": "MemberRoleChanged",\n  "RecordType": 25,\n  "Workload": "MicrosoftTeams",\n  "UserId": "it.owner@contoso-demo.invalid",\n  "TeamName": "IT-SecOps",\n  "CommunicationType": "Team",\n  "Members": [{ "UPN": "svc.temp@contoso-demo.invalid", "Role": "Owner" }]\n}',
    jsonWalkthrough: [
      'Verify immediately whether svc.temp@contoso-demo.invalid legitimately requires Owner authority over IT-SecOps.',
      'Pivot forward 30 minutes for BotAddedToTeam, AppInstalled, TeamSettingChanged, or TeamDeleted.'
    ],
    commandTitle: 'Hunt Teams Owner Promotions via PowerShell & KQL',
    commandSample: '# PowerShell export for Teams role changes\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -RecordType MicrosoftTeams -Operations MemberRoleChanged `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\Teams_RoleChanges.csv -NoTypeInformation\n\n// Sentinel KQL Owner escalation detection\nOfficeActivity\n| where RecordType == "MicrosoftTeams" and Operation == "MemberRoleChanged"\n| where tostring(Members) has "Owner"\n| project TimeGenerated, UserId, TeamName, Members\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Owner Escalation Alert',
    commandOutputSample: 'TimeGenerated        UserId                        TeamName   Members\n-------------        ------                        --------   -------\n2026-12-11T00:54:12Z it.owner@contoso-demo.invalid IT-SecOps  svc.temp@contoso-demo.invalid (Owner)',
    triageSteps: [
      'Confirm whether the promoter holds approved authority and verify their Entra sign-in history.',
      'Demote unauthorized Owners back to Member immediately (confirming follow-up MemberRoleChanged).',
      'Audit subsequent AppInstalled, BotAddedToTeam, MemberAdded, and ChannelDeleted events on that Team.',
      'Ensure guest accounts are blocked from ever holding Team Owner roles via Teams governance policy.'
    ],
    verificationChecklist: [
      'Unauthorized Owner demoted and verified cleanly.',
      'No rogue apps, bots, or guests added during the elevated window.',
      'Sensitive Teams reviewed for minimal Owner membership.'
    ],
    pitfalls: [
      'Promoting someone to Team Owner also promotes them to Microsoft 365 Group Owner, granting full SharePoint site ownership on the backing library automatically.',
      'Different Teams API versions serialize Role as numeric (1 = Owner, 2 = Member) or text—normalize both inside KQL.'
    ],
    faqs: [
      { q: 'Can promoting someone in Teams affect SharePoint permissions?', a: 'Yes, Team Owners automatically control the backing Microsoft 365 Group and SharePoint site library.' },
      { q: 'Can external guests be made Team Owners?', a: 'Guests cannot normally become full Owners unless policy/edge bugs permit, yet alerting on any #EXT# in MemberRoleChanged catches mistakes.' },
      { q: 'Which AuditVane rule relates conceptually to owner escalation?', a: 'Rule AV-011 covers privileged role escalation; pair Teams role audits with Entra role logs.' }
    ]
  },
  {
    slug: 'teams-teamcreated-shadow-team-detection',
    layoutVariant: 'hunting',
    seoTitle: 'Teams TeamCreated Shadow Team Detection',
    title: 'Teams TeamCreated: Detecting Shadow Teams & Unmonitored Collaboration',
    description: 'Spot unauthorized Microsoft Teams workspaces created for staging, off-the-record chats, or guest sharing using RecordType 25 TeamCreated logs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'Teams TeamCreated shadow team audit',
    mitreId: 'T1074',
    relatedRules: ['AV-010'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'TeamCreated logs under Purview RecordType 25 whenever an employee or administrator spawns a new Microsoft Team alongside its backing Microsoft 365 Group and SharePoint site. Monitoring TeamCreated prevents shadow workspaces created with deceptive names like IT-Helpdesk or Vendor-Temp where unmonitored guest invites, files, or phishing bots operate outside department oversight.',
    intro: [
      'Open self-service Team creation fosters agility, yet leaves security teams blind when dozens of undocumented Teams appear each week named Temp-Transfer, HR-Drafts, or Support-Test.',
      'Every newly spawned Team automatically grants its creator Owner control plus a fresh SharePoint document library—an instant staging sandbox if an employee or compromised account wants privacy.'
    ],
    deepDive: [
      'Review TeamName, UserId, and creation timestamps for deceptive corporate brand terms (Helpdesk, Security, Payroll, Migration) or rapid bursts from a single account. Correlate TeamCreated immediately with MemberAdded external guest counts and backing SharePoint FileUploaded volume to prioritize high-risk shadow workspaces.'
    ],
    scenario: [
      'Compromised account intern.ops@contoso-demo.invalid generated TeamCreated for "IT-MFA-Reset-Desk" outside business hours from an anomalous session. Within minutes the Team hosted external guests and a lure tab URL. TeamCreated alerting surfaced the fake helpdesk workspace before employees joined.'
    ],
    fieldTable: [
      ['Operation: TeamCreated', 'New Microsoft Team provisioned', 'Spoofed Helpdesk, Billing, or Temp names'],
      ['TeamName', 'Display title of new Team', 'Match against impersonation or staging terms'],
      ['UserId', 'Creator receiving initial Owner role', 'Low-privilege or compromised account'],
      ['TeamGuid', 'Unique identifier of new Team', 'Correlate to SiteCollectionCreated and bots'],
      ['CommunicationType', 'Team creation context', 'Track public org-wide vs. private Teams']
    ],
    comparisonTitle: 'Governed Project Team vs. Shadow / Spoofed Team',
    comparisonHeaders: ['Attribute', 'Authorized Team', 'Shadow / Impersonation Team'],
    comparisonRows: [
      ['TeamName', 'Follows naming prefix & owner tag', 'Helpdesk, MFA-Reset, Temp-Drop, Backup'],
      ['Creation Mode', 'IT catalog or ticket workflow', 'Ad-hoc off-hours creation'],
      ['Early Activity', 'Internal teammate onboarding', 'Immediate external guest or tab/bot drop']
    ],
    jsonTitle: 'Sample Teams TeamCreated AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-12T04:19:03Z",\n  "Operation": "TeamCreated",\n  "RecordType": 25,\n  "Workload": "MicrosoftTeams",\n  "UserId": "intern.ops@contoso-demo.invalid",\n  "TeamName": "IT-MFA-Reset-Desk",\n  "TeamGuid": "aabbccdd-0000-4000-8000-112233445566",\n  "CommunicationType": "Team"\n}',
    jsonWalkthrough: [
      'Notice the deceptive TeamName IT-MFA-Reset-Desk provisioned at 04:19 UTC by an intern account—a classic internal phishing lure signal.',
      'Re-query TeamGuid across MemberAdded, TabAdded, and FileUploaded immediately.'
    ],
    commandTitle: 'Hunt Shadow Teams & Impersonation Names via KQL',
    commandSample: '# PowerShell export for TeamCreated\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -RecordType MicrosoftTeams -Operations TeamCreated `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\Teams_Created.csv -NoTypeInformation\n\n// Sentinel KQL deceptive or rapid Team creation hunt\nOfficeActivity\n| where RecordType == "MicrosoftTeams" and Operation == "TeamCreated"\n| project TimeGenerated, UserId, TeamName, TeamGuid\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Shadow Team Alert Row',
    commandOutputSample: 'TimeGenerated        UserId                            TeamName            TeamGuid\n-------------        ------                            --------            --------\n2026-12-12T04:19:03Z intern.ops@contoso-demo.invalid   IT-MFA-Reset-Desk   aabbccdd-0000-4000-8000-112233445566',
    triageSteps: [
      'Check TeamName against protected corporate keywords and Entra blocked-word lists.',
      'Inspect MemberAdded, BotAddedToTeam, TabAdded, and backing SharePoint FileUploaded logs tied to TeamGuid.',
      'Disable or remove spoofed or unauthorized Teams promptly and revoke compromised creator sessions.',
      'Restrict self-service Microsoft 365 Group creation to governed IT request flows with naming policies.'
    ],
    verificationChecklist: [
      'Deceptive or unauthorized Team removed after evidence capture.',
      'No guests or malicious tabs/bots remained active.',
      'Entra Group naming and blocked-word policies reviewed.'
    ],
    pitfalls: [
      'Creating a Team emits both TeamCreated (RecordType 25) and SiteCollectionCreated (RecordType 4)—correlate both so SOC teams do not investigate the same workspace twice.',
      'Public org-wide Teams expose files to every licensed user automatically; audit Team privacy type during creation.'
    ],
    faqs: [
      { q: 'Can admins block employees from naming a Team "IT Helpdesk"?', a: 'Yes, Entra Microsoft 365 Group naming policies support custom blocked-word lists that stop spoofed keywords.' },
      { q: 'Does TeamCreated automatically create a SharePoint site?', a: 'Yes, every Team provisions a backing Microsoft 365 Group and SharePoint Online site collection.' },
      { q: 'Why watch TeamCreated for insider exfiltration?', a: 'Insiders occasionally spin up private Teams to stage files and invite external collaborators away from monitored department spaces.' }
    ]
  },
  {
    slug: 'teams-teamdeleted-evidence-destruction-ual',
    layoutVariant: 'playbook',
    seoTitle: 'Teams TeamDeleted Evidence Destruction',
    title: 'Teams TeamDeleted: Investigating Evidence Destruction & Recovery Windows',
    description: 'Detect sudden deletion of Microsoft Teams workspaces—and trigger 30-day soft-delete recovery quickly—using RecordType 25 TeamDeleted logs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'Teams TeamDeleted audit log recovery',
    mitreId: 'T1485',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'TeamDeleted fires under Purview RecordType 25 when an Owner or administrator deletes a Microsoft Team and begins soft-deleting its backing Microsoft 365 Group and SharePoint site. Detecting TeamDeleted immediately matters because Microsoft keeps deleted Teams recoverable for only 30 days—critical for stopping sabotage or insider cover-ups before permanent purge completes.',
    intro: [
      'When an insider finishes staging files inside a private Team—or a compromised admin seeks disruption—deleting the entire Team removes channels, conversations, and the SharePoint document library from user view in one click.',
      'Immediate alerting on TeamDeleted gives SOC and IT administrators a crisp 30-day recovery window to restore the soft-deleted Microsoft 365 Group before data disappears permanently.'
    ],
    deepDive: [
      'Correlate TeamDeleted with TeamGuid, UserId, and preceding Activity (such as MemberRemoved, ChannelDeleted, or mass FileDownloaded). Remember that a soft-deleted Team stays restorable in Entra ID Deleted Groups for 30 days unless explicitly purged permanently or covered by a Purview retention policy.'
    ],
    scenario: [
      'One hour before resigning, a project owner deleted the "Client-Transition" Team, emitting TeamDeleted from 198.51.100.88 right after FileDownloaded bursts. Alerting caught the deletion the same afternoon, allowing IT to restore the soft-deleted Group in Entra ID and preserve every contract and conversation for Legal.'
    ],
    fieldTable: [
      ['Operation: TeamDeleted', 'Microsoft Team deleted (30-day soft delete)', 'Unexpected deletion of active business Team'],
      ['TeamName', 'Deleted workspace display name', 'Active project, Legal, HR, or staging Team'],
      ['UserId', 'Owner or admin triggering deletion', 'Departing employee or rogue Owner'],
      ['TeamGuid', 'Unique Team / Group ID', 'Matches Entra Deleted Groups restore target'],
      ['CreationTime', 'Exact UTC deletion timestamp', 'Starts 30-day permanent-purge countdown']
    ],
    comparisonTitle: 'Planned Archival vs. Evidence-Destruction Deletion',
    comparisonHeaders: ['Signal', 'Routine Sunset / Archive', 'Malicious TeamDeleted'],
    comparisonRows: [
      ['Preceding Action', 'Team archived or ticket approved', 'Mass FileDownloaded or MemberRemoved'],
      ['Actor', 'IT Admin via lifecycle process', 'Departing Owner or compromised admin'],
      ['Preferred Control', 'Read-only Archive preserves history', 'Abrupt hard-facing delete before offboarding']
    ],
    jsonTitle: 'Sample Teams TeamDeleted AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-12T16:40:11Z",\n  "Operation": "TeamDeleted",\n  "RecordType": 25,\n  "Workload": "MicrosoftTeams",\n  "UserId": "proj.owner@contoso-demo.invalid",\n  "TeamName": "Client-Transition",\n  "TeamGuid": "ffeeddcc-0000-4000-8000-556677889900",\n  "CommunicationType": "Team"\n}',
    jsonWalkthrough: [
      'Record TeamGuid ffeeddcc-0000-4000-8000-556677889900 immediately so IT can locate the exact soft-deleted Entra Group inside the 30-day window.',
      'Re-check SharePoint downloads and Purview retention coverage on the Team backing site right away.'
    ],
    commandTitle: 'Alert on TeamDeleted via PowerShell & KQL',
    commandSample: '# PowerShell export for deleted Teams\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -RecordType MicrosoftTeams -Operations TeamDeleted `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\Teams_Deleted.csv -NoTypeInformation\n\n// Sentinel KQL Team deletion detection\nOfficeActivity\n| where RecordType == "MicrosoftTeams" and Operation == "TeamDeleted"\n| project TimeGenerated, UserId, TeamName, TeamGuid\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Team Deletion Alert Row',
    commandOutputSample: 'TimeGenerated        UserId                            TeamName            TeamGuid\n-------------        ------                            --------            --------\n2026-12-12T16:40:11Z proj.owner@contoso-demo.invalid   Client-Transition   ffeeddcc-0000-4000-8000-556677889900',
    triageSteps: [
      'Verify immediately whether TeamDeleted matches an approved decommissioning ticket.',
      'Restore the soft-deleted Microsoft 365 Group inside Entra ID Deleted Groups well within the 30-day window if unauthorized.',
      'Audit preceding FileDownloaded, MemberAdded, and Message/SharePoint records to determine whether the Team staged exfiltration.',
      'Check Purview retention holds and apply Archive (read-only) policies instead of allowing self-service Team deletion.'
    ],
    verificationChecklist: [
      'Unauthorized deleted Team restored from Entra soft-deleted Groups.',
      'Backing SharePoint files and channel access verified intact.',
      'Deleting actor reviewed for offboarding or account compromise.'
    ],
    pitfalls: [
      'Purging a Group permanently from Entra Deleted Groups skips the 30-day safety net entirely—alert on both TeamDeleted and permanent Group deletes.',
      'Do not forget that a Team deletion also removes its backing SharePoint site URL from normal navigation until restored.'
    ],
    faqs: [
      { q: 'How long is a deleted Microsoft Team recoverable?', a: 'Microsoft retains soft-deleted Microsoft 365 Groups (and backing Teams/SharePoint sites) for 30 days by default unless permanently purged or covered by retention holds.' },
      { q: 'Why delete a Team instead of individual files?', a: 'Deleting the Team hides channels, chat history, and library files in a single action if defenders are not watching TeamDeleted.' },
      { q: 'Should teams archive old workspaces instead of deleting?', a: 'Yes, Teams archiving freezes workspaces read-only while preserving complete legal and forensic history.' }
    ]
  },
  {
    slug: 'teams-channeladded-settingchanged-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Teams ChannelAdded & SettingChanged Audit',
    title: 'Teams ChannelAdded & TeamSettingChanged: Monitoring Config Drift',
    description: 'Detect private/shared channel sprawl and weakened guest or messaging settings inside Microsoft Teams via RecordType 25 audit telemetry.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'Teams ChannelAdded TeamSettingChanged audit',
    mitreId: 'T1562',
    relatedRules: ['AV-010', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'ChannelAdded and TeamSettingChanged under Purview RecordType 25 monitor structural and security drift inside existing Microsoft Teams. Creating private or shared channels spins up separate backing SharePoint sites with isolated permissions, while TeamSettingChanged exposes weakened guest controls, disabled message deletion restrictions, or loosened channel-management permissions inside sensitive teams.',
    intro: [
      'Teams security rarely degrades only at creation time. Over months, Team Owners quietly add Shared Channels connecting outside tenants or toggle Team settings allowing members to delete messages, upload custom apps, or invite external collaborators.',
      'Tracking ChannelAdded and TeamSettingChanged together captures structural sprawl and defensive weakening before incidents erupt.'
    ],
    deepDive: [
      'Pay special attention to ChannelType on ChannelAdded: Shared channels trigger B2B Direct Connect access from external tenants into a brand-new SharePoint site outside the parent Team roster, and Private channels carve off isolated permissions hiding files even from parent Team Owners. On TeamSettingChanged, inspect OldValue vs. NewValue inside Settings for AllowGuestCreateUpdateChannels, AllowUserDeleteMessages, or AllowOwnerDeleteMessages toggles.'
    ],
    scenario: [
      'A compromised owner inside /Finance issued ChannelAdded creating an external Shared Channel named Vendor-Review, followed by TeamSettingChanged enabling member message deletion. Monitoring caught both configuration shifts early, preventing unapproved cross-tenant file exposure and preserving message-deletion safeguards.'
    ],
    fieldTable: [
      ['Operation: ChannelAdded', 'New Standard, Private, or Shared channel', 'Shared/Private channels creating hidden SP sites'],
      ['ChannelType', 'Standard vs. Private vs. Shared', 'Shared enables direct external tenant joins'],
      ['Operation: TeamSettingChanged', 'Team security/messaging setting updated', 'Enabling AllowUserDeleteMessages or guest rights'],
      ['Settings / Old->New', 'Changed configuration key and value', 'Verify weakened deletion or app-upload flags'],
      ['TeamName / ChannelName', 'Parent Team and new channel title', 'Spot deceptive or off-topic shadow channels']
    ],
    comparisonTitle: 'Teams Channel Types & Backing Storage Risk',
    comparisonHeaders: ['Channel Type', 'Backing SharePoint Site', 'Primary Security Risk'],
    comparisonRows: [
      ['Standard', 'Folder in parent Team site', 'Inherits Team membership cleanly'],
      ['Private', 'Separate isolated site collection', 'Hidden even from parent Team Owners'],
      ['Shared', 'Separate site + B2B Direct Connect', 'Direct external-tenant access without guest object']
    ],
    jsonTitle: 'Sample Teams TeamSettingChanged AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-13T17:15:02Z",\n  "Operation": "TeamSettingChanged",\n  "RecordType": 25,\n  "Workload": "MicrosoftTeams",\n  "UserId": "fin.owner@contoso-demo.invalid",\n  "TeamName": "Finance",\n  "Settings": [{ "Name": "AllowUserDeleteMessages", "OldValue": "false", "NewValue": "true" }]\n}',
    jsonWalkthrough: [
      'Flipping AllowUserDeleteMessages from false to true weakens audit integrity right inside a regulated Finance workspace.',
      'Re-check subsequent MessageDeleted or FileDeleted events immediately after any weakened setting change.'
    ],
    commandTitle: 'Audit Teams Channel & Setting Changes via KQL',
    commandSample: '# PowerShell export for channel & setting drift\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -RecordType MicrosoftTeams -Operations ChannelAdded,TeamSettingChanged `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\Teams_ConfigDrift.csv -NoTypeInformation\n\n// Sentinel KQL Teams config & shared-channel hunt\nOfficeActivity\n| where RecordType == "MicrosoftTeams" and Operation in ("ChannelAdded","TeamSettingChanged")\n| project TimeGenerated, Operation, UserId, TeamName, ChannelName, ChannelType, Settings\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Teams Setting Drift Alert',
    commandOutputSample: 'TimeGenerated        Operation          UserId                        TeamName SettingChange\n-------------        ---------          ------                        -------- -------------\n2026-12-13T17:15:02Z fin.owner@contoso-demo.invalid Finance  AllowUserDeleteMessages: false -> true',
    triageSteps: [
      'Verify every Shared and Private ChannelAdded event against department governance rules.',
      'Inspect TeamSettingChanged diffs for weakened message-delete, guest, or custom-app flags.',
      'Confirm the Team Owner was not compromised via Entra Sign-In review.',
      'Revert unauthorized settings and lock high-compliance Teams with sensitivity labels controlling external sharing.'
    ],
    verificationChecklist: [
      'Unauthorized Shared or Private channels audited and approved or removed.',
      'Weakened message-deletion or guest flags reverted to baseline.',
      'Backing SharePoint sites of new Private/Shared channels inventoried.'
    ],
    pitfalls: [
      'Parent Team Owners cannot browse files inside a Private Channel unless explicitly added—blind spots appear quickly if ChannelAdded goes unmonitored.',
      'Shared Channels connect external Entra tenants via B2B Direct Connect without leaving traditional #EXT# entries in your user directory.'
    ],
    faqs: [
      { q: 'Why do Private Channels create blind spots?', a: 'They provision separate SharePoint site collections isolated from parent Team Owners and standard channel reports.' },
      { q: 'What is risky about Shared Channels?', a: 'They allow external tenant accounts direct access via B2B Direct Connect without standard guest invitation workflows.' },
      { q: 'Why alert when AllowUserDeleteMessages turns on?', a: 'Loosening message deletion lets compromised accounts or insiders erase sensitive chat evidence directly in Teams.' }
    ]
  },
  {
    slug: 'teams-teamssessionstarted-session-forensics',
    layoutVariant: 'walkthrough',
    seoTitle: 'Teams TeamsSessionStarted Sign-In Join',
    title: 'TeamsSessionStarted Forensics: Correlating Teams Client & IP Sessions',
    description: 'Tie Microsoft Teams sign-in anomalies, stolen tokens, and rogue devices directly to Entra logs via RecordType 25 TeamsSessionStarted telemetry.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'TeamsSessionStarted audit forensics',
    mitreId: 'T1078',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'TeamsSessionStarted logs under Purview RecordType 25 each time a user opens or re-authenticates into Microsoft Teams desktop, web, or mobile clients. Capturing ClientIP, DeviceName, and client version/platform lets analysts correlate suspicious Teams phishing or file access directly with Entra ID SigninLogs—spotting stolen session cookies replayed inside unfamiliar web browsers or foreign geographies.',
    intro: [
      'After an adversary-in-the-middle phish steals an employee Entra session cookie, attackers frequently open Microsoft Teams Web straight from their own Linux browser to read internal chats, spot IT escalation channels, and target coworkers with direct messages.',
      'TeamsSessionStarted stamps the moment that rogue Teams client booted up, anchoring device, IP, and platform clues alongside Entra Sign-In forensics.'
    ],
    deepDive: [
      'Compare DeviceName, ClientIP, and UserAgent/ExtraProperties client strings against the employee normal baseline. An employee who exclusively uses Windows Desktop Teams suddenly emitting TeamsSessionStarted from an unknown web browser on a hosting-provider IP strongly confirms active token hijacking—even when interactive MFA prompts never fired.'
    ],
    scenario: [
      'At 03:07 UTC, exec.asst@contoso-demo.invalid emitted TeamsSessionStarted from ClientIP 198.51.100.241 using a Linux Chrome web client despite exclusively working from a corporate macOS laptop. AuditVane AV-009 flagged the rapid country hop alongside Entra Sign-In logs, halting internal phishing before the attacker messaged Finance.'
    ],
    fieldTable: [
      ['Operation: TeamsSessionStarted', 'New Teams desktop, web, or mobile session', 'Unexpected web client session off-hours'],
      ['ClientIP', 'Origin IP starting Teams session', 'Foreign ASN, proxy, or multi-country hop'],
      ['DeviceName / Platform', 'Client OS or device identifier', 'OS mismatch versus Intune baseline'],
      ['UserId', 'Signed-in tenant account', 'Join directly with Entra SigninLogs UPN'],
      ['ExtraProperties / ClientVersion', 'App build or web-client metadata', 'Stale or uncommon client build strings']
    ],
    comparisonTitle: 'Normal Employee Client vs. Replayed Token Web Session',
    comparisonHeaders: ['Attribute', 'Baseline Employee Use', 'Hijacked Token Session'],
    comparisonRows: [
      ['Client Type', 'Consistent Windows/Mac desktop or iOS', 'Sudden unfamiliar Linux/web session'],
      ['IP Location', 'Home/office ISP baseline', 'Hosting provider or impossible travel IP'],
      ['Follow-On Activity', 'Scheduled meetings & team channels', 'Keyword browsing, external chats, file links']
    ],
    jsonTitle: 'Sample TeamsSessionStarted AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-13T03:07:55Z",\n  "Operation": "TeamsSessionStarted",\n  "RecordType": 25,\n  "Workload": "MicrosoftTeams",\n  "UserId": "exec.asst@contoso-demo.invalid",\n  "ClientIP": "198.51.100.241",\n  "UserAgent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0",\n  "DeviceName": "TeamsWebClient"\n}',
    jsonWalkthrough: [
      'Linux Chrome running TeamsWebClient at 03:07 UTC contrasts sharply with a known macOS corporate baseline, immediately signaling session hijack.',
      'Pivot on 198.51.100.241 inside Entra SigninLogs JSON and Exchange mail rules right away.'
    ],
    commandTitle: 'Correlate TeamsSessionStarted Anomalies in KQL',
    commandSample: '# PowerShell export for Teams session starts\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) `\n  -RecordType MicrosoftTeams -Operations TeamsSessionStarted `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\Teams_Sessions.csv -NoTypeInformation\n\n// Sentinel KQL multi-IP Teams session velocity\nOfficeActivity\n| where RecordType == "MicrosoftTeams" and Operation == "TeamsSessionStarted"\n| summarize DistinctIPs=dcount(ClientIP), IPs=make_set(ClientIP, 5) by UserId, bin(TimeGenerated, 24h)\n| where DistinctIPs >= 3\n| order by DistinctIPs desc',
    commandOutputTitle: 'Sample Multi-IP Teams Session Alert',
    commandOutputSample: 'UserId                              DistinctIPs IPs\n------                              ----------- ---\nexec.asst@contoso-demo.invalid      4           ["192.0.2.15","198.51.100.241","203.0.113.19","203.0.113.44"]',
    triageSteps: [
      'Drop Entra SigninLogs and Purview Teams exports into AuditVane to visualize geo-velocity and client shifts.',
      'Compare TeamsSessionStarted ClientIP and OS platform against Intune managed device inventory.',
      'Audit all Teams messages, chats, MemberAdded, and SharePoint file access inside the anomalous session window.',
      'Revoke Entra refresh tokens, reset passwords, and inspect MFA methods (AV-004) if token replay is confirmed.'
    ],
    verificationChecklist: [
      'Anomalous Teams client IP and platform matched against Entra Sign-In history.',
      'Compromised session revoked and MFA factors verified clean.',
      'Subsequent Teams chat and SharePoint activity reviewed inside session window.'
    ],
    pitfalls: [
      'Mobile users commuting across cellular towers legitimately switch IPs—combine IP velocity with OS change, hosting ASN, or country jumps (AV-009).',
      'Persistent desktop Teams clients only re-emit TeamsSessionStarted periodically, so check FileAccessed and SharePoint telemetry for ongoing silent activity.'
    ],
    faqs: [
      { q: 'Does TeamsSessionStarted catch hijacked Teams Web cookies?', a: 'Yes, opening Teams Web with a replayed cookie triggers a fresh TeamsSessionStarted showing the attacker browser and IP.' },
      { q: 'Should I revoke Teams sessions separately from Entra ID?', a: 'Revoking Entra refresh tokens cuts off Teams token renewals, though signing out sessions and enforcing CA policies closes access fastest.' },
      { q: 'Why pair this with AV-009?', a: 'Rule AV-009 highlights single actors spanning multiple countries or external IPs across imported logs.' }
    ]
  },
  {
    slug: 'teams-messagesent-phishing-link-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'Teams MessageSent Phishing Link Hunting',
    title: 'Teams MessageSent Audit Metadata: Hunting Phishing Links & Lures',
    description: 'Trace suspicious URL drops and lateral phishing inside Microsoft Teams using MessageSent metadata, MessageURLs, and eDiscovery follow-up.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'Teams MessageSent phishing audit log',
    mitreId: 'T1566',
    relatedRules: ['AV-009', 'AV-010'],
    readTime: '7 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'MessageSent logs metadata under Purview RecordType 25 when users send messages in Teams chats or channels (availability varies by audit tier). Crucially, standard UAL excludes plaintext message text—exposing metadata such as ChatThreadId, MessageId, TeamName, ChannelName, and MessageURLs. Defenders pivot on flagged URLs and external threads first, then pull full message content via Purview eDiscovery Content Search.',
    intro: [
      'When an attacker compromises one employee account, colleagues often trust an internal Teams ping far faster than an email. Dropping a fake Payroll-Update URL across five active group chats can harvest dozens of credentials in ten minutes.',
      'Understanding exactly what MessageSent stores—and where Purview eDiscovery must take over—saves precious time during active internal phishing response.'
    ],
    deepDive: [
      'Inspect MessageURLs, CommunicationType (OneOnOne vs. GroupChat vs. Channel), ChatThreadId, and ParticipantInfo.HasForeignTenantUsers. Never waste time searching Purview UAL exports for plaintext lure words like "urgent password"; UAL logs structural delivery and embedded link metadata only. Use ChatThreadId and MessageId to scope targeted eDiscovery searches for exact text.'
    ],
    scenario: [
      'Compromised account hr.temp@contoso-demo.invalid pushed bursts of MessageSent records carrying an external MessageURLs domain into 14 OneOnOne chats in three minutes. Audit triage pivoted onto ChatThreadId inside Purview eDiscovery to verify exact lure text, warned recipients immediately, and blocked the phishing domain in Defender.'
    ],
    fieldTable: [
      ['Operation: MessageSent', 'Metadata event for a Teams chat/channel post', 'Rapid identical-URL blast across many chats'],
      ['MessageURLs', 'Embedded HTTP/HTTPS links inside message', 'Unrecognized login or file-share lure URLs'],
      ['ChatThreadId', 'Unique conversation thread identifier', 'Scopes targeted Purview eDiscovery search'],
      ['MessageId', 'Unique identifier of the sent message', 'Pinpoints exact message for content review'],
      ['HasForeignTenantUsers', 'Indicates external tenant chat participant', 'External phishing or data-leak thread']
    ],
    comparisonTitle: 'Purview UAL MessageSent vs. eDiscovery Content Search',
    comparisonHeaders: ['Data Type', 'Purview UAL (RecordType 25)', 'Purview eDiscovery Search'],
    comparisonRows: [
      ['Sender & Timestamp', 'Included directly', 'Included directly'],
      ['ChatThreadId / URLs', 'Metadata & MessageURLs (when logged)', 'Full message body & attachments'],
      ['Plaintext Message Text', 'NOT stored in UAL', 'Available via authorized eDiscovery role']
    ],
    jsonTitle: 'Sample Teams MessageSent AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-14T15:09:33Z",\n  "Operation": "MessageSent",\n  "RecordType": 25,\n  "Workload": "MicrosoftTeams",\n  "UserId": "hr.temp@contoso-demo.invalid",\n  "ClientIP": "203.0.113.166",\n  "CommunicationType": "OneOnOne",\n  "ChatThreadId": "19:demo-thread-8821@thread.v2",\n  "MessageId": "1734188973000",\n  "MessageURLs": ["https://auth-reset-demo.invalid/verify"]\n}',
    jsonWalkthrough: [
      'MessageURLs reveals the suspicious auth-reset-demo.invalid destination directly in metadata without needing plaintext chat access.',
      'Pass ChatThreadId 19:demo-thread-8821@thread.v2 to eDiscovery when Legal requires full transcript capture.'
    ],
    commandTitle: 'Hunt Teams Phishing Link Bursts via PowerShell & KQL',
    commandSample: '# PowerShell export for Teams MessageSent metadata\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) `\n  -RecordType MicrosoftTeams -Operations MessageSent `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\Teams_MessageSent.csv -NoTypeInformation\n\n// Sentinel KQL URL-containing message burst\nOfficeActivity\n| where RecordType == "MicrosoftTeams" and Operation == "MessageSent"\n| where isnotempty(MessageURLs)\n| summarize Msgs=count(), Threads=dcount(ChatThreadId), URLs=make_set(MessageURLs, 10) by UserId, bin(TimeGenerated, 10m)\n| where Threads >= 5',
    commandOutputTitle: 'Sample Teams Link Blast Summary',
    commandOutputSample: 'UserId                         Msgs Threads URLs\n------                         ---- ------- ----\nhr.temp@contoso-demo.invalid   14   14      ["https://auth-reset-demo.invalid/verify"]',
    triageSteps: [
      'Filter MessageSent bursts showing sudden spikes in distinct ChatThreadId targets containing external MessageURLs.',
      'Extract malicious URLs and block them immediately via Defender Tenant Allow/Block Lists.',
      'Submit the scoped ChatThreadId list to authorized Purview eDiscovery analysts for full plaintext verification.',
      'Notify impacted internal recipients not to click and revoke the compromised sender Entra session.'
    ],
    verificationChecklist: [
      'External phishing URLs extracted and blocked tenant-wide.',
      'All impacted recipient ChatThreadIds inventoried for notification.',
      'Targeted eDiscovery hold placed if full transcript preservation is needed.'
    ],
    pitfalls: [
      'Do not expect MessageSent body text inside standard UAL CSV exports—Teams chat message bodies require Purview eDiscovery permissions and retention.',
      'Check licensing/audit configuration early because MessageSent event availability depends on tenant Purview Audit / Teams logging settings.'
    ],
    faqs: [
      { q: 'Does standard Purview UAL store plaintext Teams chat messages?', a: 'No. UAL records metadata (such as sender, thread ID, timestamp, and URLs where available), while plaintext bodies require Purview eDiscovery.' },
      { q: 'Why watch Teams links in addition to email phishing?', a: 'Internal Teams messages bypass traditional email gateways and enjoy high coworker trust.' },
      { q: 'What Microsoft Defender policy helps stop bad Teams URLs?', a: 'Enable Defender for Office 365 Safe Links protection specifically for Microsoft Teams alongside Zero-hour Auto Purge (ZAP) for Teams.' }
    ]
  },
  {
    slug: 'teams-messageedited-evidence-alteration',
    layoutVariant: 'walkthrough',
    seoTitle: 'Teams MessageEdited Evidence Alteration',
    title: 'Teams MessageEdited Forensics: Detecting Post-Send Evidence Alteration',
    description: 'Identify silent post-send edits of phishing lures, payment instructions, or HR threats in Microsoft Teams via MessageEdited metadata logs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'Teams MessageEdited audit forensics',
    mitreId: 'T1565',
    relatedRules: ['AV-012'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'MessageEdited logs metadata under Purview RecordType 25 whenever a user alters a previously sent Microsoft Teams chat or channel message. Defenders monitor MessageEdited for two subtle abuses: attackers swapping benign shared links for malicious URLs after recipients reply, and insiders rewriting incriminating chat statements during disputes—both requiring Purview retention and eDiscovery to recover original text.',
    intro: [
      'Most users assume a harmless greeting message containing a shared project link stays static forever. In Microsoft Teams, senders can edit messages silently—swapping a benign URL for a credential harvester or rewriting bank-instruction approvals long after the initial read.',
      'MessageEdited captures the edit timestamp, actor, and thread metadata so investigators know exactly when a conversation history changed.'
    ],
    deepDive: [
      'Compare MessageEdited MessageId and CreationTime against original MessageSent timestamps (and check MessageURLs if present). Large edit delays—or edits occurring immediately after an external alert or HR investigation launch—signal potential record tampering. Preserve both original and edited message versions through Microsoft Purview retention policies, which store edited copies inside the hidden Teams Substrate folder.'
    ],
    scenario: [
      'During a disputed vendor payment review, Finance swore the chat approval listed Bank A, yet live Teams displayed Bank B. Querying MessageEdited uncovered an edit to MessageId 1734190012000 executed three days later by a compromised manager session from 198.51.100.129. Purview retention preserved the original Bank A version for Legal.'
    ],
    fieldTable: [
      ['Operation: MessageEdited', 'Previously sent Teams message altered', 'Edits occurring days after original post'],
      ['MessageId', 'ID matching original MessageSent', 'Measures time lag from send to edit'],
      ['ChatThreadId', 'Conversation thread holding edited post', 'Scopes eDiscovery transcript pull'],
      ['MessageURLs', 'Updated URLs present in edited message', 'Detects benign-to-phishing link swaps'],
      ['UserId', 'Author editing the message', 'Verify matches original sender and normal IP']
    ],
    comparisonTitle: 'Typo Fix vs. Suspicious Post-Send Alteration',
    comparisonHeaders: ['Factor', 'Routine Typo Correction', 'Tampering / Link Swap'],
    comparisonRows: [
      ['Edit Delay', 'Seconds to 2 minutes after send', 'Hours or days after conversation moved on'],
      ['URL Change', 'None', 'New external domain injected via MessageURLs'],
      ['Context', 'Normal work hours', 'After account hijack or dispute start']
    ],
    jsonTitle: 'Sample Teams MessageEdited AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-14T22:18:04Z",\n  "Operation": "MessageEdited",\n  "RecordType": 25,\n  "Workload": "MicrosoftTeams",\n  "UserId": "fin.mgr@contoso-demo.invalid",\n  "ClientIP": "198.51.100.129",\n  "ChatThreadId": "19:demo-ap-thread@thread.v2",\n  "MessageId": "1734190012000",\n  "CommunicationType": "GroupChat"\n}',
    jsonWalkthrough: [
      'Using MessageId 1734190012000 links this late-night edit straight back to the original send timestamp—proving post-approval tampering occurred.',
      'Request Purview eDiscovery extraction on the thread to recover preserved pre-edit copies.'
    ],
    commandTitle: 'Hunt Late Post-Send MessageEdited Events in KQL',
    commandSample: '// Sentinel KQL late edits on Teams messages\nlet Sent = OfficeActivity | where RecordType == "MicrosoftTeams" and Operation == "MessageSent" | project SentTime=TimeGenerated, MessageId, ChatThreadId, UserId;\nlet Edited = OfficeActivity | where RecordType == "MicrosoftTeams" and Operation == "MessageEdited" | project EditTime=TimeGenerated, MessageId, ChatThreadId, EditIP=ClientIP;\nSent\n| join kind=inner Edited on MessageId\n| extend DelayHours = datetime_diff("hour", EditTime, SentTime)\n| where DelayHours >= 12\n| project SentTime, EditTime, DelayHours, UserId, ChatThreadId, EditIP',
    commandOutputTitle: 'Sample Late Message Edit Alert',
    commandOutputSample: 'SentTime             EditTime             DelayHours UserId                       EditIP\n--------             --------             ---------- ------                       ------\n2026-12-11T14:20:00Z 2026-12-14T22:18:04Z 80         fin.mgr@contoso-demo.invalid 198.51.100.129',
    triageSteps: [
      'Correlate MessageEdited MessageId with MessageSent to compute send-to-edit latency.',
      'Investigate any MessageURLs change introducing external or unapproved links.',
      'Place an immediate Purview eDiscovery hold covering the sender mailbox/Substrate folder to retain original text.',
      'Check Entra sign-in logs for the EditIP if tampering coincided with unusual access hours.'
    ],
    verificationChecklist: [
      'Original and edited versions preserved via Purview retention or eDiscovery hold.',
      'EditIP matched against Entra Sign-In history.',
      'No swapped malicious URLs left live inside active chats.'
    ],
    pitfalls: [
      'Without an active Teams retention policy, users editing messages overwrite what live UI shows—enable retention policies ahead of incidents so pre-edit snapshots stay preserved.',
      'Audit event tier licensing dictates whether granular MessageEdited metadata appears in UAL; confirm tenant coverage during tabletop testing.'
    ],
    faqs: [
      { q: 'Can I see the original deleted words inside UAL alone?', a: 'No. UAL records edit metadata; recovering original text requires Purview retention policies plus eDiscovery Content Search.' },
      { q: 'Why do attackers edit an old Teams message instead of sending a new one?', a: 'Editing an older trusted thread avoids triggering fresh notifications or obvious outbound blasts while swapping embedded links.' },
      { q: 'Does disabling message editing stop this risk?', a: 'Teams messaging policies allow admins to disable user editing and deletion inside regulated departments.' }
    ]
  },
  {
    slug: 'teams-appinstalled-malicious-app-detection',
    layoutVariant: 'hunting',
    seoTitle: 'Teams AppInstalled Malicious App Detection',
    title: 'Teams AppInstalled: Detecting Sideloaded & Rogue Microsoft Teams Apps',
    description: 'Catch unauthorized third-party integrations and custom sideloaded packages in Microsoft Teams by hunting RecordType 25 AppInstalled logs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'Teams AppInstalled malicious app audit',
    mitreId: 'T1199',
    relatedRules: ['AV-005'],
    readTime: '7 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'AppInstalled logs under Purview RecordType 25 whenever a user or Team Owner adds an app from the Teams Store or sideloads a custom app package. Auditing AppDistributionMode, AppId, and AppName uncovers rogue custom apps, shadow AI note-takers, and over-permissioned third-party integrations accessing team chats, calendars, and SharePoint files.',
    intro: [
      'Microsoft Teams has evolved into an app runtime hosting thousands of connectors, workflow bots, and meeting-transcription assistants. With one careless click, a user installs an unvetted store app—or sideloads a custom ZIP package—extending persistent hooks directly into corporate conversations.',
      'Hunting AppInstalled illuminates every new integration entering your collaboration fabric before silent scraping begins.'
    ],
    deepDive: [
      'Inspect AppDistributionMode closely: Store apps still require vendor vetting, yet Custom or Sideloaded distribution modes warrant immediate high-severity review unless created by internal engineering. Pivot immediately on AppId in Entra ID Enterprise Applications to inspect granted Microsoft Graph permissions and OAuth consent logs (AuditVane AV-005).'
    ],
    scenario: [
      'A compromised Team Owner executed AppInstalled inside /Executive-Comms installing a custom sideloaded package named "Audio-Summary-Tool" (AppDistributionMode Custom). Pivoting to Entra Enterprise Apps revealed broad delegated chat-reading consent approved minutes earlier from 203.0.113.84.'
    ],
    fieldTable: [
      ['Operation: AppInstalled', 'App installed into user scope or Team', 'Unapproved AI note-takers or custom packages'],
      ['AppDistributionMode', 'Store, TenantCatalog, or Custom/Sideloaded', 'Custom/Sideloaded outside Dev teams is high risk'],
      ['AppName', 'Display title of installed app', 'Generic utility or spoofed Microsoft label'],
      ['AppId', 'Unique Teams/Entra app identifier', 'Join directly to Entra OAuth consent logs'],
      ['TeamName / Scope', 'Target Team or personal user install', 'Executive, Legal, HR, or Security Teams']
    ],
    comparisonTitle: 'Approved Catalog App vs. Rogue / Sideloaded Teams App',
    comparisonHeaders: ['Factor', 'Approved Integration', 'Rogue / High-Risk App'],
    comparisonRows: [
      ['Distribution Mode', 'TenantCatalog (admin approved)', 'Custom / Sideloaded or blocked publisher'],
      ['Entra Permissions', 'Least-privilege scoped grant', 'Broad Chat.Read, Files.Read.All, Mail.Read'],
      ['Target Scope', 'Piloted IT or dept Team', 'Sensitive Exec/HR Team installed off-hours']
    ],
    jsonTitle: 'Sample Teams AppInstalled AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-15T10:28:40Z",\n  "Operation": "AppInstalled",\n  "RecordType": 25,\n  "Workload": "MicrosoftTeams",\n  "UserId": "exec.owner@contoso-demo.invalid",\n  "TeamName": "Executive-Comms",\n  "AppName": "Audio-Summary-Tool",\n  "AppId": "77889900-0000-4000-8000-abcdef123456",\n  "AppDistributionMode": "Custom"\n}',
    jsonWalkthrough: [
      'AppDistributionMode Custom inside Executive-Comms warrants instant review of who built Audio-Summary-Tool and what Entra permissions it requested.',
      'Check AppId 77889900-0000-4000-8000-abcdef123456 in Entra AuditLogs for matching Consent to application entries.'
    ],
    commandTitle: 'Hunt Custom & Unapproved Teams AppInstalled via KQL',
    commandSample: '# PowerShell export for Teams app installs\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -RecordType MicrosoftTeams -Operations AppInstalled `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\Teams_AppInstalled.csv -NoTypeInformation\n\n// Sentinel KQL sideloaded or unapproved Teams apps\nOfficeActivity\n| where RecordType == "MicrosoftTeams" and Operation == "AppInstalled"\n| project TimeGenerated, UserId, TeamName, AppName, AppId, AppDistributionMode\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Custom Teams App Alert',
    commandOutputSample: 'TimeGenerated        UserId                            TeamName         AppName            AppDistributionMode\n-------------        ------                            --------         -------            -------------------\n2026-12-15T10:28:40Z exec.owner@contoso-demo.invalid   Executive-Comms  Audio-Summary-Tool Custom',
    triageSteps: [
      'Inspect AppDistributionMode, AppName, and AppId for every unapproved Teams installation.',
      'Review matching Entra Enterprise Application permissions and OAuth consents (AV-005).',
      'Uninstall unvetted apps from Teams Admin Center and revoke associated OAuth grants in Entra ID.',
      'Disable custom app sideloading globally in Teams App Setup policies except inside dedicated developer groups.'
    ],
    verificationChecklist: [
      'Unapproved custom/store Teams apps uninstalled and blocked in Teams Admin Center.',
      'Associated Entra OAuth grants and service principals disabled.',
      'Custom app upload restricted to approved developer policies.'
    ],
    pitfalls: [
      'Allowing users to install third-party apps freely often bypasses procurement privacy checks—especially for AI meeting recorders accessing confidential calls.',
      'Removing an app from one Team does not revoke its Entra ID OAuth grant if users separately consented to it personally.'
    ],
    faqs: [
      { q: 'Should enterprises block Teams app sideloading?', a: 'Yes, disable custom app uploads for general staff and restrict sideloading strictly to an isolated developer policy.' },
      { q: 'How do I check what data a Teams app can read?', a: 'Look up its AppId in Entra Enterprise Applications -> Permissions to inspect delegated and application Graph scopes.' },
      { q: 'Does AuditVane cover related OAuth app consents?', a: 'Yes, rule AV-005 flags illicit OAuth consents and service principal grants inside Entra audit logs.' }
    ]
  },
  {
    slug: 'teams-botaddedtoteam-persistence-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'Teams BotAddedToTeam Persistence Hunting',
    title: 'Teams BotAddedToTeam: Hunting Rogue Bots & Collaboration Persistence',
    description: 'Detect unauthorized bots added to Microsoft Teams channels for message monitoring, phishing, or C2 persistence using BotAddedToTeam logs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'Teams BotAddedToTeam persistence audit',
    mitreId: 'T1098',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'BotAddedToTeam fires under Purview RecordType 25 whenever an automated bot identity is attached to a Microsoft Team or channel. Because bots persist independently of employee password resets—receiving mentions, posting automated lures, or interacting with channel context—auditing BotAddedToTeam alongside Entra app registrations prevents stealthy collaboration persistence inside critical workspaces.',
    intro: [
      'After revoking a compromised user password and MFA factor, defenders sometimes overlook automated bots added to corporate Teams channels during the intrusion window. Unlike human accounts, bots authenticate using app credentials and keep interacting quietly inside the channel.',
      'Monitoring BotAddedToTeam catches automated persistence additions immediately before teams grow accustomed to talking to an impostor assistant.'
    ],
    deepDive: [
      'Examine AddOnName, AddOnType (Bot), BotId, TeamName, and UserId. Verify whether BotId traces back to an approved Teams Admin Center catalog entry or an unknown Azure Bot / Entra App registration created inside the same timeframe. Unrecognized bots added inside Incident-Response, Finance, or IT Support channels warrant immediate ejection and credential review.'
    ],
    scenario: [
      'A compromised admin attached an unapproved bot named "Ticket-Helper-Bot" inside /IT-Operations (BotAddedToTeam) while resetting an unrelated user password. Even after the admin session ended, the bot kept posting spoofed IT prompts until SOC matched BotId back to a rogue Entra app registration and removed both.'
    ],
    fieldTable: [
      ['Operation: BotAddedToTeam', 'Automated bot added to Team/channel', 'Unknown bot outside approved IT catalog'],
      ['AddOnName / BotId', 'Bot display name and unique ID', 'Generic helpdesk, reminder, or alert names'],
      ['AddOnType', 'Distinguishes Bot vs. Tab vs. Connector', 'Confirm Bot attachment specifically'],
      ['TeamName', 'Team granting bot interaction', 'High-value IT, SecOps, Finance, or HR Teams'],
      ['UserId', 'Owner/admin adding the bot', 'Verify change ticket and sign-in risk']
    ],
    comparisonTitle: 'Approved Automation Bot vs. Rogue Persistence Bot',
    comparisonHeaders: ['Check', 'Sanctioned ChatOps Bot', 'Unauthorized / Rogue Bot'],
    comparisonRows: [
      ['Bot Origin', 'Published vendor or approved internal app', 'Fresh unknown BotId / custom package'],
      ['Entra Ownership', 'Documented app team & review', 'Unowned app created off-hours'],
      ['Channel Scope', 'Dedicated alerts/ops channel', 'Executive, HR, or IT Support Teams']
    ],
    jsonTitle: 'Sample Teams BotAddedToTeam AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-15T23:12:08Z",\n  "Operation": "BotAddedToTeam",\n  "RecordType": 25,\n  "Workload": "MicrosoftTeams",\n  "UserId": "ops.admin@contoso-demo.invalid",\n  "TeamName": "IT-Operations",\n  "AddOnName": "Ticket-Helper-Bot",\n  "AddOnType": "Bot",\n  "BotId": "28:demo-bot-991122"\n}',
    jsonWalkthrough: [
      'AddOnType Bot plus a 23:12 UTC installation into IT-Operations flags a potential persistence or impersonation vector.',
      'Locate the matching bot/app registration in Entra ID to revoke client secrets and remove the bot from every Team.'
    ],
    commandTitle: 'Hunt Unapproved Bots in Teams via PowerShell & KQL',
    commandSample: '# PowerShell export for Teams bots\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -RecordType MicrosoftTeams -Operations BotAddedToTeam `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\Teams_Bots.csv -NoTypeInformation\n\n// Sentinel KQL bot additions audit\nOfficeActivity\n| where RecordType == "MicrosoftTeams" and Operation == "BotAddedToTeam"\n| project TimeGenerated, UserId, TeamName, AddOnName, BotId\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Unauthorized Bot Alert',
    commandOutputSample: 'TimeGenerated        UserId                        TeamName        AddOnName          BotId\n-------------        ------                        --------        ---------          -----\n2026-12-15T23:12:08Z ops.admin@contoso-demo.invalid IT-Operations  Ticket-Helper-Bot  28:demo-bot-991122',
    triageSteps: [
      'Confirm whether AddOnName and BotId match an approved catalog entry and documented IT ticket.',
      'Locate the backing Entra ID application registration to inspect permissions and secrets.',
      'Remove the bot from the Team, block it globally inside Teams Admin Center Manage Apps, and disable the Entra service principal.',
      'Review channel history during the bot active lifetime for spoofed prompts or outbound links.'
    ],
    verificationChecklist: [
      'Rogue bot removed from all Teams and blocked in Teams Admin Center.',
      'Backing Entra app registration credentials disabled.',
      'Channel members advised if spoofed prompts appeared.'
    ],
    pitfalls: [
      'Password resets on the user who added the bot do NOT disconnect the bot itself—always eject the bot and revoke app credentials.',
      'Built-in Microsoft bots (such as Polly/Workflows/Forms) appear legitimately in some tenants; maintain a baseline allowlist of approved BotIds.'
    ],
    faqs: [
      { q: 'Does disabling the adding user account stop a Teams bot?', a: 'No. Bots authenticate via application credentials independent of human user passwords.' },
      { q: 'Where should admins block rogue bots tenant-wide?', a: 'Block the app/bot globally in Teams Admin Center -> Manage apps, and disable its service principal inside Entra ID.' },
      { q: 'Why watch IT Support channels for new bots?', a: 'Helpdesk impersonation lures blended directly into IT channels earn immediate employee trust.' }
    ]
  },
  {
    slug: 'teams-tabadded-phishing-tab-audit-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'Teams TabAdded Phishing Tab Detection',
    title: 'Teams TabAdded Forensics: Detecting Phishing & Rogue Website Tabs',
    description: 'Catch deceptive embedded login pages and malicious website tabs pinned inside Microsoft Teams channels via RecordType 25 TabAdded telemetry.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'Teams TabAdded phishing tab audit',
    mitreId: 'T1566',
    relatedRules: ['AV-010'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'TabAdded logs under Purview RecordType 25 whenever a user pins a new tab—including external Website tabs—to the top bar of a Microsoft Teams channel or chat. Attackers abuse Website tabs titled "Payroll Portal" or "MFA Verification" to embed credential-harvesting pages right inside the trusted Teams frame without ever emailing a suspicious link.',
    intro: [
      'Employees rarely expect a phishing site to appear as a pinned tab across the top navigation bar of their daily department channel. Once pinned, it looks like an official company shortcut for weeks—bypassing email gateways completely.',
      'Auditing TabAdded exposes newly pinned external websites, app tabs, and unexpected shortcuts inside sensitive Teams before coworkers type passwords into them.'
    ],
    deepDive: [
      'Inspect AddOnName (the pinned tab label), AddOnType (Website vs. built-in app), ChannelName, TeamName, and ExtraProperties/ContentUrl for the destination domain. Highlight generic Website tabs containing authentication, payroll, invoice, or verify keywords pointing outside approved corporate domains.'
    ],
    scenario: [
      'A hijacked member account pinned a Website tab named "2026 Bonus Portal" inside /All-Company General pointing to bonus-login-demo.invalid (TabAdded). Because no email was sent, Safe Links for email stayed silent—until TabAdded alerting spotted the external Website URL and removed the tab immediately.'
    ],
    fieldTable: [
      ['Operation: TabAdded', 'New tab pinned inside channel or chat', 'External Website tab with login/payroll label'],
      ['AddOnName', 'Visible title shown on channel tab bar', 'MFA Verify, Bonus Portal, Secure Doc'],
      ['AddOnType', 'Tab category (Website, SharePoint, App)', 'Website tab pointing off corporate domains'],
      ['TeamName / ChannelName', 'Target Team and channel hosting tab', 'High-visibility General or company-wide channels'],
      ['UserId', 'Actor pinning the tab', 'Verify ticket and Entra sign-in history']
    ],
    comparisonTitle: 'Routine Channel Tab vs. Embedded Phishing Tab',
    comparisonHeaders: ['Factor', 'Routine Productivity Tab', 'Phishing / Rogue Tab'],
    comparisonRows: [
      ['Tab Type', 'Planner, OneNote, internal SharePoint', 'External Website tab'],
      ['Target URL', 'Internal corporate / approved SaaS', 'Unfamiliar lookalike or auth-themed domain'],
      ['Channel Reach', 'Small working project team', 'General, All-Company, or Finance channel']
    ],
    jsonTitle: 'Sample Teams TabAdded AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-16T09:14:22Z",\n  "Operation": "TabAdded",\n  "RecordType": 25,\n  "Workload": "MicrosoftTeams",\n  "UserId": "staff.user@contoso-demo.invalid",\n  "TeamName": "All-Company",\n  "ChannelName": "General",\n  "AddOnName": "2026 Bonus Portal",\n  "AddOnType": "Website",\n  "ExtraProperties": [{ "Key": "ContentUrl", "Value": "https://bonus-login-demo.invalid/signin" }]\n}',
    jsonWalkthrough: [
      'Website tab pointing to bonus-login-demo.invalid pinned inside All-Company General creates tenant-wide credential exposure.',
      'Check Entra SigninLogs for affected employees if the tab stayed visible for more than a few minutes.'
    ],
    commandTitle: 'Hunt External Website Tabs in Teams via KQL',
    commandSample: '# PowerShell export for pinned Teams tabs\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -RecordType MicrosoftTeams -Operations TabAdded `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\Teams_Tabs.csv -NoTypeInformation\n\n// Sentinel KQL external Website tab hunt\nOfficeActivity\n| where RecordType == "MicrosoftTeams" and Operation == "TabAdded"\n| where tostring(AddOnType) == "Website" or tostring(AuditData) has "ContentUrl"\n| project TimeGenerated, UserId, TeamName, ChannelName, AddOnName, ExtraProperties\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Phishing Tab Alert Row',
    commandOutputSample: 'TimeGenerated        UserId                          TeamName     ChannelName AddOnName         TargetURL\n-------------        ------                          --------     ----------- ---------         ---------\n2026-12-16T09:14:22Z staff.user@contoso-demo.invalid All-Company  General     2026 Bonus Portal https://bonus-login-demo.invalid/signin',
    triageSteps: [
      'Inspect AddOnName, AddOnType, and target ContentUrl without entering credentials into the external site.',
      'Remove malicious Website tabs immediately and block the target domain in Defender and web proxies.',
      'Check member click telemetry or Entra sign-ins for possible credential submissions while pinned.',
      'Revoke the pinning user Entra session if account takeover is confirmed.'
    ],
    verificationChecklist: [
      'Rogue Website tab removed from channel navigation bar.',
      'Malicious domain added to Defender Tenant Allow/Block Lists.',
      'Proxy and Entra sign-in logs checked for affected coworkers.'
    ],
    pitfalls: [
      'Standard channel members—not just Team Owners—can often pin tabs by default unless Team settings restrict member tab management.',
      'Some Website tabs fail iframe embedding silently yet still show an "Open in browser" button launching the phishing page externally.'
    ],
    faqs: [
      { q: 'Can ordinary members pin phishing tabs inside Teams?', a: 'Yes, if Team settings leave AllowCreateUpdateRemoveTabs enabled for regular members.' },
      { q: 'Why do attackers prefer pinning a tab over emailing a link?', a: 'Tabs bypass email filters and remain persistently visible at the top of busy channels until manually deleted.' },
      { q: 'How do I prevent rogue tab pinning on company-wide channels?', a: 'Turn off member tab creation inside sensitive or All-Company Teams so only vetted Owners can modify navigation.' }
    ]
  },
  {
    slug: 'teams-external-federation-policy-changes',
    layoutVariant: 'reference',
    seoTitle: 'Teams External Federation Policy Changes',
    title: 'Teams External Federation Policy Changes: Auditing Open-Access Drift',
    description: 'Detect weakened Microsoft Teams federation allowing external helpdesk phishing by monitoring Set-CsTenantFederationConfiguration and access policies.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'Teams external federation policy audit',
    mitreId: 'T1562',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'Open Microsoft Teams external federation enables unvetted trial tenants to message employees directly as spoofed "IT Helpdesk" accounts, bypassing email filters entirely. Auditing Set-CsTenantFederationConfiguration and Set-CsExternalAccessPolicy changes catches policy drift that re-enables AllowFederatedUsers, drops AllowedDomains restrictions, or permits unmanaged external accounts to initiate chats and calls.',
    intro: [
      'Modern social engineering groups increasingly skip email altogether and contact targets directly inside Microsoft Teams—taking advantage of open tenant-to-tenant federation. Locking federation down to an explicit partner domain allowlist eliminates that highway immediately.',
      'Just like SharePoint sharing rules, however, a single rushed admin edit or compromised Teams Administrator can widen federation back open to the entire Microsoft cloud in seconds.'
    ],
    deepDive: [
      'Monitor SkypeForBusinessCmdlets / Teams Admin audit logs for Set-CsTenantFederationConfiguration and Set-CsExternalAccessPolicy. Scrutinize AllowFederatedUsers, AllowTeamsConsumer, AllowedDomainsAsAList, and BlockedDomains changes. Shifting from AllowedDomains allowlisting to open federation (AllowAllKnownDomains) dramatically increases Helpdesk-impersonation vishing and chat phishing risk.'
    ],
    scenario: [
      'An administrator troubleshooting a vendor call flipped Set-CsTenantFederationConfiguration to AllowAllKnownDomains temporarily and forgot to revert it. Within 48 hours, external trial-tenant accounts attempted unsolicited chats with three IT employees. Federation policy alerting flagged the open drift and prompted immediate restoration of the strict domain allowlist.'
    ],
    fieldTable: [
      ['Set-CsTenantFederationConfiguration', 'Tenant-wide Teams federation rule change', 'Opening AllowedDomains to all external tenants'],
      ['Set-CsExternalAccessPolicy', 'Per-user or global external chat policy', 'EnableFederationAccess switched True broadly'],
      ['AllowTeamsConsumer', 'Controls chat with personal Teams accounts', 'Enabled unexpectedly for general employees'],
      ['AllowedDomainsAsAList', 'Explicit partner domain allowlist', 'Broad wildcards or emptied domain restrictions'],
      ['UserId / ClientIP', 'Admin executing policy change', 'Verify IT change ticket and PIM approval']
    ],
    comparisonTitle: 'Hardened Teams Federation vs. Open Helpdesk-Phish Exposure',
    comparisonHeaders: ['Setting', 'Hardened Posture', 'High-Risk Exposure'],
    comparisonRows: [
      ['External Domains', 'Allow ONLY specific partner domains', 'Allow all external M365 domains'],
      ['Personal Teams Accounts', 'AllowTeamsConsumer = False', 'Open chat with unmanaged personal accounts'],
      ['Blocked / Trial Tenants', 'Default-deny outside allowlist', 'Reactive blocklist after phish arrives']
    ],
    jsonTitle: 'Sample Teams Federation Policy Change Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-16T14:05:19Z",\n  "Operation": "Set-CsTenantFederationConfiguration",\n  "Workload": "MicrosoftTeams",\n  "RecordType": 25,\n  "UserId": "teams.admin@contoso-demo.invalid",\n  "ClientIP": "192.0.2.201",\n  "Parameters": [\n    { "Name": "AllowFederatedUsers", "Value": "True" },\n    { "Name": "AllowTeamsConsumer", "Value": "True" },\n    { "Name": "AllowedDomains", "Value": "AllowAllKnownDomains" }\n  ]\n}',
    jsonWalkthrough: [
      'AllowDomains switched to AllowAllKnownDomains alongside AllowTeamsConsumer True instantly exposes every user to external unsolicited messages.',
      'Re-check Teams MeetingDetail, CallDetail, and foreign-tenant MemberAdded events immediately following any open window.'
    ],
    commandTitle: 'Alert on Teams Federation Drift via PowerShell & KQL',
    commandSample: '# PowerShell export for Teams federation policy changes\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) `\n  -Operations Set-CsTenantFederationConfiguration,Set-CsExternalAccessPolicy `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\Teams_FedPolicy.csv -NoTypeInformation\n\n// Sentinel KQL Teams federation widening alert\nOfficeActivity\n| where Operation in ("Set-CsTenantFederationConfiguration","Set-CsExternalAccessPolicy")\n| project TimeGenerated, Operation, UserId, ClientIP, Parameters\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Federation Drift Alert',
    commandOutputSample: 'TimeGenerated        Operation                           UserId                           KeyChange\n-------------        ---------                           ------                           ---------\n2026-12-16T14:05:19Z Set-CsTenantFederationConfiguration teams.admin@contoso-demo.invalid AllowedDomains=AllowAllKnownDomains',
    triageSteps: [
      'Verify every Set-CsTenantFederationConfiguration and Set-CsExternalAccessPolicy change against approved tickets.',
      'Revert unintended AllowAllKnownDomains or AllowTeamsConsumer expansions back to explicit allowlisting.',
      'Hunt for external chats, calls, or suspicious file shares initiated during the open-federation interval.',
      'Place Teams Administrator behind Entra PIM requiring documented business justification.'
    ],
    verificationChecklist: [
      'Tenant federation confirmed restricted to explicit approved partner domains.',
      'Personal Teams consumer chats blocked unless explicitly exempted.',
      'Foreign-tenant contact attempts during drift window reviewed.'
    ],
    pitfalls: [
      'Teams external access changes can propagate over minutes to hours—test with an approved external account rather than assuming instant cutover.',
      'Default Teams policies allow open federation out of the box on many legacy tenants; run Get-CsTenantFederationConfiguration today to confirm your baseline.'
    ],
    faqs: [
      { q: 'What is the single best defense against Teams Helpdesk phishing?', a: 'Switch Teams External Access from Allow all domains to Allow only specific external domains approved by your organization.' },
      { q: 'Should I block personal consumer Teams accounts?', a: 'Yes, disabling AllowTeamsConsumer removes unsolicited messages from unverified personal Microsoft accounts.' },
      { q: 'Does open federation affect SharePoint guest invites too?', a: 'They are separate settings—harden both Teams External Access and SharePoint External Sharing domain allowlists together.' }
    ]
  },
  {
    slug: 'teams-meetingdetail-external-attendee-audit',
    layoutVariant: 'walkthrough',
    seoTitle: 'Teams MeetingDetail External Attendee Audit',
    title: 'Teams MeetingDetail Forensics: Auditing External Attendees & Screen Shares',
    description: 'Trace uninvited external participants, rogue meeting recordings, and social-engineering calls using Teams MeetingDetail audit metadata.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'Teams MeetingDetail external attendee',
    mitreId: 'T1566',
    relatedRules: ['AV-009', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'MeetingDetail records metadata under Purview RecordType 25 summarizing Microsoft Teams meetings, including organizers, attendees, join/leave times, and external participant flags. Security teams use it to scope confidential meetings joined by uninvited outsiders, reconstruct IT-impersonation remote-support lures, and spot unauthorized external meeting recordings or screen-sharing sessions.',
    intro: [
      'Forwarded calendar invites and open meeting lobbies let unexpected guests slip quietly into strategy briefings—or let external impersonators pull employees into urgent "IT support" troubleshooting sessions urging screen share and remote-tool installs.',
      'MeetingDetail telemetry reconstructs exactly who joined, from which tenant, when they entered, and how long the meeting lasted.'
    ],
    deepDive: [
      'Inspect MeetingDetailId, Organizers, Attendees, IsExternal flags, JoinTime, LeaveTime, and Modality. Focus on confidential executive meetings carrying unexpected external participants, plus one-on-one meetings with unknown external organizers right before EDR alerts fire—a signature indicator of Teams-driven remote-support social engineering.'
    ],
    scenario: [
      'An EDR alert fired on a finance workstation after a user launched an unapproved remote-support binary. Checking Teams MeetingDetail revealed an unscheduled 18-minute call two minutes earlier between the employee and an external organizer from a newly seen tenant (IsExternal true)—confirming initial Teams social engineering.'
    ],
    fieldTable: [
      ['Operation: MeetingDetail', 'Completed Teams meeting metadata summary', 'Unexpected external participant in internal call'],
      ['IsExternal', 'Marks presence of external attendees', 'True on confidential or unplanned IT calls'],
      ['Organizers / Attendees', 'Host and participant roster', 'Unfamiliar external domain or anonymous caller'],
      ['JoinTime / LeaveTime', 'Exact attendance timestamps', 'Align directly with EDR process execution'],
      ['Modality', 'Audio, Video, ScreenShare flags', 'ScreenShare during external Helpdesk lure']
    ],
    comparisonTitle: 'Scheduled Partner Briefing vs. Social-Engineering Meeting',
    comparisonHeaders: ['Factor', 'Approved External Call', 'Impersonation / Lure Call'],
    comparisonRows: [
      ['Organizer', 'Known internal/partner contact', 'Unknown external trial tenant'],
      ['Calendar History', 'Planned invite matching project', 'Impromptu unscheduled session'],
      ['Concurrent Alerts', 'None', 'Followed closely by EDR tool install or auth risk']
    ],
    jsonTitle: 'Sample Teams MeetingDetail AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-17T16:40:12Z",\n  "Operation": "MeetingDetail",\n  "RecordType": 25,\n  "Workload": "MicrosoftTeams",\n  "UserId": "fin.analyst@contoso-demo.invalid",\n  "MeetingDetailId": "mtg-demo-44102",\n  "IsExternal": true,\n  "Modality": "Audio;ScreenShare",\n  "Attendees": ["fin.analyst@contoso-demo.invalid", "support@external-demo.invalid"],\n  "JoinTime": "2026-12-17T16:22:00Z",\n  "LeaveTime": "2026-12-17T16:40:00Z"\n}',
    jsonWalkthrough: [
      'ScreenShare modality with support@external-demo.invalid finishing two minutes prior to an EDR incident builds a decisive root-cause link.',
      'Re-check Teams CallDetail and MemberAdded across the same external domain for other targeted employees.'
    ],
    commandTitle: 'Hunt External Teams MeetingDetail Sessions via KQL',
    commandSample: '# PowerShell export for Teams MeetingDetail\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) `\n  -RecordType MicrosoftTeams -Operations MeetingDetail `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\Teams_Meetings.csv -NoTypeInformation\n\n// Sentinel KQL external meetings with screen share\nOfficeActivity\n| where RecordType == "MicrosoftTeams" and Operation == "MeetingDetail"\n| where tostring(AuditData) has "\\"IsExternal\\":true" or tostring(AuditData) has "ScreenShare"\n| project TimeGenerated, UserId, MeetingDetailId, AuditData\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample External Meeting Alert Row',
    commandOutputSample: 'TimeGenerated        UserId                               MeetingDetailId ExternalModality\n-------------        ------                               --------------- ----------------\n2026-12-17T16:40:12Z fin.analyst@contoso-demo.invalid     mtg-demo-44102  Audio;ScreenShare',
    triageSteps: [
      'Correlate MeetingDetail timestamps directly with endpoint EDR alerts and Entra sign-in anomalies.',
      'Extract external organizer/attendee domains to sweep across the tenant for other contacted employees.',
      'Inspect OneDrive Recordings folders to check whether sensitive meetings were recorded or shared externally.',
      'Enforce Teams Meeting lobby controls (Only organizers/invited users bypass lobby) and disable anonymous joining for sensitive teams.'
    ],
    verificationChecklist: [
      'External organizer/attendee domains swept tenant-wide for additional targets.',
      'Endpoint EDR checked for remote-access tools executed during meeting window.',
      'Meeting lobby and anonymous-join policies tightened.'
    ],
    pitfalls: [
      'MeetingDetail summarizes completed calls asynchronously—live ongoing calls may not populate into Purview UAL until shortly after hanging up.',
      'Anonymous web-browser guests lack verified tenant domains, so tighten lobby admission settings alongside audit alerting.'
    ],
    faqs: [
      { q: 'Does MeetingDetail include a recording of what was said?', a: 'No, it stores metadata only; actual recordings save to OneDrive or SharePoint as MP4 files emitting RecordType 6 logs.' },
      { q: 'Why pair MeetingDetail with EDR alerts?', a: 'External Helpdesk lures commonly instruct employees over ScreenShare to launch remote tools moments before endpoint alerts fire.' },
      { q: 'How do I stop uninvited people entering meetings?', a: 'Configure Teams Meeting Policies so only people in your organization bypass the lobby and turn off anonymous join where unnecessary.' }
    ]
  },
  {
    slug: 'teams-calldetail-vishing-audit-forensics',
    layoutVariant: 'hunting',
    seoTitle: 'Teams CallDetail VoIP & Vishing Forensics',
    title: 'Teams CallDetail Forensics: Hunting VoIP Vishing & Helpdesk Impersonation',
    description: 'Detect unsolicited external voice calls, callback scams, and Teams vishing campaigns using RecordType 25 CallDetail telemetry and duration patterns.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'Teams CallDetail vishing audit',
    mitreId: 'T1566',
    relatedRules: ['AV-009'],
    readTime: '6 min read',
    published: '2026-12-18',
    updated: '2026-12-20',
    directAnswer: 'CallDetail records completed Microsoft Teams audio/video call metadata under Purview RecordType 25, including Caller, Callee, CallDirection, CallType, IsExternal, and Duration. SOC teams hunt clusters of inbound external calls from unfamiliar domains or PSTN numbers to detect vishing campaigns impersonating IT Helpdesk, executives, or vendors before employees surrender MFA codes or install tools.',
    intro: [
      'Text messages are easy to doubt; a live confident voice on Microsoft Teams feels urgent and authoritative. Threat actors now pair email bombing or chat pings with direct external Teams voice calls claiming to be internal IT fixing a jammed mailbox.',
      'CallDetail logs preserve who rang whom, whether the call was answered and held for minutes, and which external tenants touched your staff.'
    ],
    deepDive: [
      'Group CallDetail records by external Caller domain or phone number hitting multiple internal Callee accounts within short bursts. Calls exceeding 180 seconds warrant immediate follow-up interviews and EDR checks—employees who hang up inside 10 seconds likely ignored the lure, whereas 10-minute external calls frequently involve live MFA-code coaching or screen-share installs.'
    ],
    scenario: [
      'Over 25 minutes, an external tenant caller helpdesk.voip@external-demo.invalid placed seven inbound Teams calls (CallDetail, IsExternal true) to finance employees. Six lasted under 12 seconds; one ran 640 seconds. Rapid triage reached that seventh employee immediately, resetting credentials before an attacker-guided login succeeded.'
    ],
    fieldTable: [
      ['Operation: CallDetail', 'Completed Teams voice/video call metadata', 'Inbound external burst targeting multiple staff'],
      ['Caller / Callee', 'Originating and receiving accounts/numbers', 'Single external caller dialing many employees'],
      ['IsExternal', 'Flags external tenant or PSTN calls', 'True on unsolicited Helpdesk-style rings'],
      ['Duration', 'Total length in seconds', 'Long calls (180s+) warrant immediate check'],
      ['CallDirection', 'Inbound vs. Outbound', 'Clustered Inbound external bursts signal vishing']
    ],
    comparisonTitle: 'Routine Vendor Call vs. Coordinated Vishing Campaign',
    comparisonHeaders: ['Metric', 'Normal Business Call', 'Vishing Spray'],
    comparisonRows: [
      ['Callee Spread', '1 to 2 ongoing project contacts', '5+ unrelated staff in 30 minutes'],
      ['Duration Profile', 'Consistent scheduled length', 'Mostly short rejects + 1–2 long catches'],
      ['Domain History', 'Recurring approved vendor', 'Brand-new external domain or spoofed Helpdesk']
    ],
    jsonTitle: 'Sample Teams CallDetail AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-18T14:50:11Z",\n  "Operation": "CallDetail",\n  "RecordType": 25,\n  "Workload": "MicrosoftTeams",\n  "UserId": "ap.clerk@contoso-demo.invalid",\n  "CallId": "call-demo-77102",\n  "CallDirection": "Inbound",\n  "Caller": "helpdesk.voip@external-demo.invalid",\n  "Callee": "ap.clerk@contoso-demo.invalid",\n  "IsExternal": true,\n  "Duration": 640\n}',
    jsonWalkthrough: [
      'A 640-second (10+ minute) inbound external call from helpdesk.voip@external-demo.invalid stands out immediately for urgent employee callback verification.',
      'Check Entra SigninLogs and MFA registration changes (AV-004) for ap.clerk@contoso-demo.invalid inside that exact 15-minute window.'
    ],
    commandTitle: 'Hunt Inbound External Teams Vishing Bursts in KQL',
    commandSample: '# PowerShell export for Teams CallDetail\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) `\n  -RecordType MicrosoftTeams -Operations CallDetail `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\Teams_Calls.csv -NoTypeInformation\n\n// Sentinel KQL external caller spray hunt\nOfficeActivity\n| where RecordType == "MicrosoftTeams" and Operation == "CallDetail"\n| where tostring(AuditData) has "\\"IsExternal\\":true"\n| summarize Calls=count(), MaxDuration=max(toint(Duration)) by UserId, bin(TimeGenerated, 1h)\n| order by MaxDuration desc',
    commandOutputTitle: 'Sample External Vishing Alert',
    commandOutputSample: 'UserId                         Calls MaxDuration\n------                         ----- -----------\nap.clerk@contoso-demo.invalid  1     640',
    triageSteps: [
      'Group inbound external CallDetail rows by Caller identity and count distinct targeted employees.',
      'Prioritize employees who stayed on external calls longer than 180 seconds for rapid out-of-band check-ins.',
      'Audit Entra SigninLogs, MFA registrations (AV-004), and endpoint EDR around each long-duration call timestamp.',
      'Block confirmed vishing domains/tenants in Teams External Access and issue a brief internal advisory.'
    ],
    verificationChecklist: [
      'Every long-duration external call recipient verified safe via out-of-band contact.',
      'Entra MFA registration and EDR telemetry checked cleanly for targeted staff.',
      'Malicious caller domain blocked in Teams External Access.'
    ],
    pitfalls: [
      'CallDetail logs after calls conclude, so rely on user reporting and strict external federation allowlists for real-time blocking.',
      'Sales and recruiting teams handle high legitimate external call volume—exclude dedicated PSTN queues or filter specifically on unknown federated M365 domains.'
    ],
    faqs: [
      { q: 'Does Teams CallDetail store call audio recordings?', a: 'No, Purview UAL logs metadata (caller, callee, duration, external status) only.' },
      { q: 'Why focus on the longest calls inside a spray?', a: 'Short calls usually indicate rejected rings, whereas multi-minute external calls mark victims most likely coached through logins or installs.' },
      { q: 'What blocks federated vishing most effectively?', a: 'Restricting Teams External Access strictly to an allowlist of verified partner domains blocks unsolicited trial-tenant calls entirely.' }
    ]
  },
  {
    slug: 'teams-file-sharing-sharepoint-correlation',
    layoutVariant: 'reference',
    seoTitle: 'Teams File Sharing vs SharePoint Logs',
    title: 'Correlating Teams File Sharing (RecordType 25) With SharePoint Site Logs',
    description: 'Stop missing file theft inside Microsoft Teams by correlating RecordType 25 chat/channel events with RecordType 6 SharePoint and OneDrive logs.',
    pillar: 'sharepoint-soc',
    pillarLabel: 'SharePoint, OneDrive & Teams',
    primaryKeyword: 'Teams file sharing SharePoint correlation',
    mitreId: 'T1530',
    relatedRules: ['AV-010'],
    readTime: '9 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'Microsoft Teams does not store uploaded documents inside RecordType 25 logs. Channel files write into the backing SharePoint Team site (/Shared Documents/<Channel>), while 1:1 and group chat files save inside the sender OneDrive (/Documents/Microsoft Teams Chat Files). Accurate investigations correlate RecordType 25 chat/membership context with RecordType 6 FileUploaded, FileDownloaded, and RecordType 14 sharing events.',
    intro: [
      'One of the most frequent mistakes during Microsoft 365 investigations is filtering Purview exclusively on RecordType MicrosoftTeams expecting to see which confidential spreadsheets were dropped into a chat.',
      'Under the hood, Teams acts purely as the collaboration front end—delegating all document storage, versioning, and external download tracking straight to SharePoint Online and OneDrive.'
    ],
    deepDive: [
      'Remember the two-path storage architecture: files uploaded in a Standard Channel sit at /sites/<TeamName>/Shared Documents/<ChannelName> (or separate site collections for Private and Shared Channels). Files shared in 1:1 or Group Chats save in the sender OneDrive under /personal/<sender>/Documents/Microsoft Teams Chat Files, automatically triggering RecordType 14 sharing permissions for chat participants. Joining both RecordTypes by UserId, timestamp, and SiteUrl gives complete end-to-end provenance.'
    ],
    scenario: [
      'HR suspected an exiting manager shared Customer-Pricing.csv inside a private Teams chat. Querying RecordType 25 alone showed zero file entries—until the analyst expanded to RecordType 6 and 14 targeting /Documents/Microsoft Teams Chat Files, surfacing FileUploaded, SharingSet, and the external recipient FileDownloaded three minutes later.'
    ],
    fieldTable: [
      ['RecordType 25 (MicrosoftTeams)', 'Chat, Team, guest, tab, and bot metadata', 'Shows WHO joined and WHICH chat/channel'],
      ['RecordType 6 (SharePointFileOperation)', 'Actual file upload, view, download, delete', 'Shows WHICH file moved in Teams'],
      ['RecordType 14 (SharePointSharingOperation)', 'Link & chat-participant ACL grants', 'Exposes external sharing inside chats'],
      ['Microsoft Teams Chat Files', 'Sender OneDrive folder for chat attachments', 'Primary blind spot in 1:1/group chat leaks'],
      ['Shared Documents/<Channel>', 'Backing Team SharePoint channel path', 'Stores all files posted in Standard Channels']
    ],
    comparisonTitle: 'Where Microsoft Teams Stores Every Uploaded File',
    comparisonHeaders: ['Teams Location', 'Backing Cloud Storage Path', 'Purview File Log RecordType'],
    comparisonRows: [
      ['1:1 or Group Chat', 'Sender OneDrive /Microsoft Teams Chat Files', 'RecordType 6 + RecordType 14'],
      ['Standard Channel', '/sites/<Team>/Shared Documents/<Channel>', 'RecordType 6'],
      ['Private / Shared Channel', 'Separate dedicated SharePoint site URL', 'RecordType 6 (+ cross-tenant ACLs)']
    ],
    jsonTitle: 'Sample RecordType 6 File Uploaded via Teams Chat',
    jsonSample: '{\n  "CreationTime": "2026-12-19T13:18:45Z",\n  "Operation": "FileUploaded",\n  "RecordType": 6,\n  "Workload": "OneDrive",\n  "UserId": "sales.mgr@contoso-demo.invalid",\n  "ClientIP": "192.0.2.190",\n  "SiteUrl": "https://contoso-demo-my.sharepoint.com/personal/sales_mgr",\n  "SourceRelativeUrl": "Documents/Microsoft Teams Chat Files",\n  "SourceFileName": "Customer-Pricing.csv"\n}',
    jsonWalkthrough: [
      'Even though the user dragged Customer-Pricing.csv inside Microsoft Teams chat, Purview logs Workload OneDrive and RecordType 6.',
      'Pair this timestamp against RecordType 25 MemberAdded or ChatCreated to identify everyone sitting inside that chat thread.'
    ],
    commandTitle: 'Correlate Teams Metadata & Backing Storage Files in KQL',
    commandSample: '# PowerShell export spanning BOTH Teams metadata and SharePoint/OneDrive files\nSearch-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) `\n  -UserIds "sales.mgr@contoso-demo.invalid" -RecordType MicrosoftTeams,SharePointFileOperation,SharePointSharingOperation `\n  -SessionId ([guid]::NewGuid()) -SessionCommand ReturnLargeSet -ResultSize 5000 |\n  Export-Csv .\\Teams_SP_Correlated.csv -NoTypeInformation\n\n// Sentinel KQL chat-attachment uploads & downloads\nOfficeActivity\n| where SourceRelativeUrl has "Microsoft Teams Chat Files"\n| where Operation in ("FileUploaded","FileDownloaded","SharingSet")\n| project TimeGenerated, Operation, UserId, SourceFileName, ClientIP, SiteUrl\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample Correlated Chat File Transfer',
    commandOutputSample: 'TimeGenerated        Operation      UserId                          SourceFileName       SiteUrl\n-------------        ---------      ------                          --------------       -------\n2026-12-19T13:18:45Z FileUploaded   sales.mgr@contoso-demo.invalid  Customer-Pricing.csv .../personal/sales_mgr\n2026-12-19T13:21:10Z FileDownloaded peer.ext@contoso-demo.invalid   Customer-Pricing.csv .../personal/sales_mgr',
    triageSteps: [
      'Always export RecordType 25, RecordType 6, and RecordType 14 together when investigating Microsoft Teams leaks.',
      'Filter RecordType 6 for SourceRelativeUrl containing Microsoft Teams Chat Files to isolate 1:1 and group chat attachments.',
      'Check TeamName/ChannelName backing SharePoint sites (including separate sites for Private and Shared Channels).',
      'Import the combined CSV into AuditVane to review timeline order and trigger AV-010 exfiltration checks in one view.'
    ],
    verificationChecklist: [
      'RecordType 25, RecordType 6, and RecordType 14 all included in investigation scope.',
      'Both OneDrive Teams Chat Files and channel SharePoint sites audited.',
      'Private/Shared Channel standalone SharePoint URLs checked for external downloads.'
    ],
    pitfalls: [
      'Filtering exclusively by Workload MicrosoftTeams drops every single file upload, download, and share triggered inside Teams chats and channels.',
      'Remember that even if a user deletes the chat message later, the uploaded file stays inside OneDrive Microsoft Teams Chat Files until explicitly deleted there too.'
    ],
    faqs: [
      { q: 'Why are Teams file downloads missing when filtering Workload=MicrosoftTeams?', a: 'Teams delegates storage to SharePoint Online and OneDrive, so uploads, views, and downloads record under RecordType 6 with SharePoint or OneDrive workloads.' },
      { q: 'Where are 1:1 Teams chat attachments actually saved?', a: 'Inside the sender personal OneDrive folder named Documents/Microsoft Teams Chat Files.' },
      { q: 'Can AuditVane analyze mixed Teams and SharePoint CSV exports together?', a: 'Yes, dropping a combined Purview UAL CSV into AuditVane unifies chronological events across RecordType 6, 14, and 25 client-side.' }
    ]
  }
];

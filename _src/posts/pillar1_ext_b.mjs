export const PILLAR_1_EXT_B = [
  {
    slug: 'o365-management-activity-api-subscriptions-guide',
    layoutVariant: 'playbook',
    seoTitle: 'O365 Management Activity API Subscriptions Guide',
    title: 'Office 365 Management Activity API Subscriptions Setup & Health',
    description: 'Configure and monitor Office 365 Management Activity API subscriptions for Audit.Exchange, SharePoint, Entra, General, and DLP.All content types.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Office 365 Management Activity API subscriptions',
    mitreId: 'T1562',
    relatedRules: ['AV-012'],
    readTime: '7 min read',
    published: '2026-12-06',
    updated: '2026-12-09',
    directAnswer: 'The Office 365 Management Activity API requires active per-content-type subscriptions under manage.office.com before blobs are exposed for polling or webhook push. Teams must explicitly start Audit.Exchange, Audit.SharePoint, Audit.AzureActiveDirectory, Audit.General, and DLP.All using ActivityFeed.Read permissions, and poll within the seven-day blob retention window to prevent gaps.',
    intro: [
      'Even when Unified Audit Logging is turned on inside Microsoft Purview, SIEM collectors receive zero records until each Management Activity API content type subscription is activated and kept healthy.',
      'Understanding subscription lifecycle rules, permission scopes, NextPageUri pagination, and the 24-hour query window limit protects teams from silent telemetry outages.'
    ],
    deepDive: [
      'Subscription endpoints sit at https://manage.office.com/api/v1.0/{tenantId}/activity/feed/subscriptions/{action}. After authenticating with an Entra app granted Office 365 Management APIs ActivityFeed.Read (plus ActivityFeed.ReadDlp for DLP.All), collectors invoke start, list, content, or stop.',
      'Content blobs remain available for only seven days after creation, and each content listing request accepts at most a 24-hour UTC span between startTime and endTime. Large tenants must follow the NextPageUri response header until absent to avoid skipping shards.'
    ],
    scenario: [
      'During an incident affecting billing@contoso-demo.invalid, SOC analysts find zero Purview events in their SIEM despite active Purview UI logs. Running subscriptions/list reveals DLP.All and Audit.General were disabled six months earlier after a secret rotation failure, explaining the blind spot.'
    ],
    fieldTable: [
      ['contentType', 'Audit stream category subscribed', 'Disabled stream creates silent telemetry gap'],
      ['status', 'Subscription state (enabled or disabled)', 'Must remain enabled across all five types'],
      ['webhook.address', 'Optional HTTPS push callback endpoint', 'Certificate expiry stops push notifications'],
      ['contentUri', 'Temporary blob URL containing JSON events', 'Fetch with same OAuth bearer token'],
      ['NextPageUri', 'HTTP response header for pagination', 'Ignoring it silently drops high-volume shards'],
      ['ActivityFeed.ReadDlp', 'Separate permission required for DLP.All', 'Missing scope returns 401/403 on DLP polling']
    ],
    comparisonTitle: 'Polling vs. Webhook Subscription Mode',
    comparisonHeaders: ['Approach', 'Reliability Profile', 'Operational Overhead'],
    comparisonRows: [
      ['Scheduled Polling', 'Predictable recovery after outages within 7 days', 'Simple cron; must manage 24h windows and dedup'],
      ['Webhook Push', 'Lower detection latency via near-real-time callbacks', 'Requires public TLS endpoint and secret validation'],
      ['Hybrid (Recommended)', 'Webhook speed backed by periodic gap-check polls', 'Prevents silent drops during webhook downtime']
    ],
    jsonTitle: 'Sample subscriptions/list API Response',
    jsonSample: '[\n  {\n    "contentType": "Audit.Exchange",\n    "status": "enabled",\n    "webhook": null\n  },\n  {\n    "contentType": "DLP.All",\n    "status": "enabled",\n    "webhook": {\n      "address": "https://siem.contoso-demo.invalid/o365-hook",\n      "status": "enabled"\n    }\n  }\n]',
    jsonWalkthrough: [
      'Verify every expected contentType reports status "enabled"; a missing entry means that workload feed is not active and will not emit blobs.'
    ],
    commandTitle: 'List & Start Management API Subscriptions via curl',
    commandSample: 'curl -sS -H "Authorization: Bearer $TOKEN" \\\n  "https://manage.office.com/api/v1.0/$TENANT_ID/activity/feed/subscriptions/list"\n\ncurl -sS -X POST -H "Authorization: Bearer $TOKEN" \\\n  "https://manage.office.com/api/v1.0/$TENANT_ID/activity/feed/subscriptions/start?contentType=Audit.Exchange"',
    commandOutputTitle: 'Sample Start Subscription Response',
    commandOutputSample: '{"contentType":"Audit.Exchange","status":"enabled","webhook":null}',
    triageSteps: [
      'Query subscriptions/list and confirm all five standard content types show enabled status.',
      'Check Entra app registration permissions for ActivityFeed.Read and ActivityFeed.ReadDlp.',
      'Monitor collector metrics for NextPageUri handling, HTTP 429 throttling, and zero-event intervals.',
      'Backfill gaps older than seven days using Search-UnifiedAuditLog or Graph auditLogQuery.'
    ],
    verificationChecklist: [
      'Confirm all five content types appear enabled with recent contentCreated timestamps.',
      'Verify SIEM alerts trigger if any content type stops emitting beyond baseline thresholds.',
      'Confirm collector tokens authenticate using certificates or managed credentials with rotation alerts.'
    ],
    pitfalls: [
      'Starting a subscription does not retroactively publish older blobs from before activation; backfill missed historical windows separately.',
      'A single HTTP 200 content response can omit later shards if NextPageUri is ignored.'
    ],
    faqs: [
      { q: 'How long are content blobs kept in the Management Activity API?', a: 'Microsoft retains published content blobs for seven days; longer historical retrieval requires Purview Audit Search, PowerShell, or Graph auditLogQuery.' },
      { q: 'Why does DLP.All fail even when ActivityFeed.Read works?', a: 'DLP.All requires the separate ActivityFeed.ReadDlp permission scope consented in Entra ID.' },
      { q: 'Can one tenant have multiple independent SIEM consumers?', a: 'The API allows one subscription definition per content type per tenant with a single webhook target, though polling apps can fetch blobs independently.' }
    ]
  },
  {
    slug: 'management-api-audit-exchange-content-type',
    layoutVariant: 'reference',
    seoTitle: 'Management API: Audit.Exchange Schema Guide',
    title: 'Office 365 Management API: Audit.Exchange Content Type Schema',
    description: 'Reference guide for streaming and parsing the Audit.Exchange content type from the Office 365 Management Activity API into SIEM pipelines.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Audit.Exchange content type schema',
    mitreId: 'T1114',
    relatedRules: ['AV-001', 'AV-007', 'AV-008'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-10',
    directAnswer: 'Audit.Exchange is the Office 365 Management Activity API content type carrying Exchange Online admin cmdlets, single-item mailbox edits, bulk deletes, and aggregated MailItemsAccessed records. Unlike wrapped CSV exports, each fetched content blob returns a raw JSON array of audit objects directly ready for normalization and deduplication by Id.',
    intro: [
      'Teams streaming Exchange telemetry directly into Sentinel, Splunk, or local archival storage pull Audit.Exchange blobs rather than running manual PowerShell loops.',
      'Because one Audit.Exchange JSON array mixes RecordType 1, 2, 3, and 50 shapes side-by-side, parsers must inspect RecordType before promoting optional keys like Parameters, AffectedItems, or Folders.'
    ],
    deepDive: [
      'Every blob fetched from a contentUri is a JSON array of heterogeneous objects sharing core header keys: Id, CreationTime, RecordType, Operation, OrganizationId, UserType, UserId, and Workload. Exchange-specific attributes appear conditionally by RecordType.',
      'High-volume tenants frequently observe delayed delivery on Audit.Exchange blobs compared to CreationTime timestamps, so SIEM ingestion rules should watermark by blob contentCreated time and deduplicate overlapping pulls by Id.'
    ],
    scenario: [
      'A collector pulls an Audit.Exchange blob containing 1,240 mixed records covering finance@contoso-demo.invalid. Proper RecordType branching extracts Parameters from a New-InboxRule event alongside MailAccessType Sync from MailItemsAccessed, linking persistence and email collection in one pass.'
    ],
    fieldTable: [
      ['Id', 'Unique GUID matching CSV RecordId', 'Primary deduplication key across blob polls'],
      ['RecordType', 'Numeric workload schema selector', 'Determines whether Parameters or Folders exist'],
      ['MailboxOwnerUPN', 'Target mailbox identity', 'Missing on some tenant-wide admin cmdlets'],
      ['ClientIP / ClientIPAddress', 'Two distinct IP key names across shapes', 'Normalize both keys and strip :port suffixes'],
      ['Parameters[]', 'Cmdlet arguments on admin records', 'Holds forwarding targets and transport flags'],
      ['OperationProperties[]', 'Metadata array on MailItemsAccessed', 'Carries MailAccessType and IsThrottled']
    ],
    comparisonTitle: 'Audit.Exchange API JSON vs. Purview CSV Export',
    comparisonHeaders: ['Characteristic', 'Audit.Exchange Blob', 'Purview UAL CSV'],
    comparisonRows: [
      ['JSON Wrapping', 'Raw array of flat/nested JSON objects', 'Escaped AuditData string column'],
      ['Primary ID Field', 'Id GUID inside each object', 'RecordId column (mirrors Id)'],
      ['IP Field Naming', 'Mixes ClientIP and ClientIPAddress', 'Same inside flattened AuditData']
    ],
    jsonTitle: 'Sample Audit.Exchange JSON Array Snippet',
    jsonSample: '[\n  {\n    "Id": "11111111-0000-4000-8000-000000000022",\n    "CreationTime": "2026-12-07T09:11:02Z",\n    "RecordType": 1,\n    "Operation": "Set-Mailbox",\n    "Workload": "Exchange",\n    "UserId": "admin@contoso-demo.invalid",\n    "ClientIP": "198.51.100.22:50120",\n    "Parameters": [{ "Name": "ForwardingSmtpAddress", "Value": "smtp:copy@example.invalid" }]\n  }\n]',
    jsonWalkthrough: [
      'Notice the blob root is a JSON array rather than a wrapper object; ingest pipelines iterate elements directly and coalesce ClientIP and ClientIPAddress.'
    ],
    commandTitle: 'Fetch Audit.Exchange Content Blobs via Python',
    commandSample: 'import requests\nurl = f"https://manage.office.com/api/v1.0/{tenant}/activity/feed/subscriptions/content"\nparams = {"contentType": "Audit.Exchange", "startTime": start_iso, "endTime": end_iso}\nresp = requests.get(url, headers={"Authorization": f"Bearer {token}"}, params=params, timeout=30)\nfor blob in resp.json():\n    events = requests.get(blob["contentUri"], headers={"Authorization": f"Bearer {token}"}, timeout=30).json()',
    commandOutputTitle: 'Sample Parsed Blob Count',
    commandOutputSample: 'Blob contentId=20261207091100... events=1240 recordTypes=[1, 2, 3, 50]',
    triageSteps: [
      'Request Audit.Exchange content listings using UTC windows up to 24 hours wide.',
      'Follow every NextPageUri header until empty and download each unique contentUri.',
      'Branch schema normalization by RecordType and coalesce ClientIP with ClientIPAddress.',
      'Deduplicate events by Id and alert on unexpected forwarding, inbox rules, or MailItemsAccessed spikes.'
    ],
    verificationChecklist: [
      'Confirm parser handles all mixed RecordType shapes without dropping rows on missing keys.',
      'Verify overlapping polls yield zero duplicate Id records in destination storage.',
      'Confirm blob download lag stays within acceptable SOC SLA.'
    ],
    pitfalls: [
      'Audit.Exchange does not include unified Exchange DLP policy matches; those require DLP.All.',
      'Because ClientIP sometimes carries a trailing port while ClientIPAddress usually does not, unnormalized IP joins miss correlations.'
    ],
    faqs: [
      { q: 'Does Audit.Exchange include MailItemsAccessed?', a: 'Yes, RecordType 50 ExchangeItemAggregated events stream inside Audit.Exchange when enabled/licensed.' },
      { q: 'Why are some records dated hours earlier than contentCreated?', a: 'Exchange pipelines buffer and publish telemetry asynchronously, creating normal ingestion lag between event CreationTime and blob publication.' },
      { q: 'Do I need to unescape AuditData when using Audit.Exchange?', a: 'No; Management Activity API blobs emit structured JSON objects natively rather than CSV-escaped AuditData strings.' }
    ]
  },
  {
    slug: 'management-api-audit-sharepoint-content-type',
    layoutVariant: 'walkthrough',
    seoTitle: 'Management API: Audit.SharePoint Schema Guide',
    title: 'Office 365 Management API: Audit.SharePoint Content Type Schema',
    description: 'Stream and normalize Audit.SharePoint blobs covering SharePoint Online, OneDrive, Teams files, and external sharing link operations.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Audit.SharePoint content type schema',
    mitreId: 'T1530',
    relatedRules: ['AV-010'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-11',
    directAnswer: 'Audit.SharePoint streams SharePoint Online, OneDrive for Business, and Teams document-library telemetry from the Office 365 Management Activity API, bundling RecordType 4 (site/permission events), RecordType 6 (file operations), and RecordType 14 (sharing links). Collectors must paginate aggressively because file telemetry dominates enterprise volume.',
    intro: [
      'In nearly every Microsoft 365 tenant, Audit.SharePoint produces more blobs per hour than all other content types combined—driven by browser previews, sync clients, and Teams channel files.',
      'Sizing collectors for Audit.SharePoint concurrency, NextPageUri traversal, and smart filtering keeps data-exfiltration visibility sharp without blowing SIEM ingestion budgets.'
    ],
    deepDive: [
      'Every blob merges SharePoint and OneDrive records distinguishable via the Workload property ("SharePoint" vs. "OneDrive") and SiteUrl prefix. Key schema fields include ObjectId, SourceRelativeUrl, SourceFileName, ClientIP, UserAgent, TargetUserOrGroupName, and ItemType.',
      'Optional cost-control filtering should happen only after archiving raw blobs to inexpensive cold storage—filtering out FileAccessed prematurely risks losing evidence of document reconnaissance during an incident.'
    ],
    scenario: [
      'During peak Monday sync traffic, Contoso’s naive script stops reading Audit.SharePoint after page one, missing 180 later blobs containing AnonymousLinkCreated events for ops@contoso-demo.invalid. Adding full NextPageUri looping restores complete coverage.'
    ],
    fieldTable: [
      ['Workload', 'Differentiates SharePoint vs. OneDrive', 'OneDrive indicates personal site storage'],
      ['RecordType', '4 (general), 6 (file), or 14 (sharing)', 'Guides enrichment and alert routing'],
      ['ObjectId', 'Full encoded URL to touched item', 'Often duplicates SiteUrl + path'],
      ['SourceFileName', 'Target file name without folder', 'Useful for sensitive file naming rules'],
      ['EventData', 'Supplementary XML or string metadata', 'Details link scope or permission changes'],
      ['ClientIP / UserAgent', 'Client origin and HTTP agent string', 'Detects scripted bulk downloads']
    ],
    comparisonTitle: 'Audit.SharePoint RecordType Breakdown',
    comparisonHeaders: ['RecordType', 'Category', 'Storage / Alert Tier'],
    comparisonRows: [
      ['4 (SharePoint)', 'Site admin, groups, sharing settings', 'High-priority hot analytics'],
      ['6 (SharePointFileOperation)', 'Downloads, syncs, edits, deletes', 'Archive all; alert on download bursts'],
      ['14 (SharePointSharingOperation)', 'Links and guest invitations', 'High-priority hot analytics']
    ],
    jsonTitle: 'Sample Audit.SharePoint Blob Entry',
    jsonSample: '[\n  {\n    "Id": "22222222-0000-4000-8000-000000000023",\n    "CreationTime": "2026-12-08T13:15:42Z",\n    "RecordType": 6,\n    "Operation": "FileSyncDownloadedFull",\n    "Workload": "SharePoint",\n    "UserId": "ops@contoso-demo.invalid",\n    "ClientIP": "192.0.2.61",\n    "SiteUrl": "https://contoso.sharepoint.invalid/sites/Projects/",\n    "SourceRelativeUrl": "Shared Documents",\n    "SourceFileName": "Contracts-2026.zip"\n  }\n]',
    jsonWalkthrough: [
      'Both Workload and SiteUrl clarify library context, while FileSyncDownloadedFull captures complete file delivery to a syncing client.'
    ],
    commandTitle: 'Paginate Audit.SharePoint Safely with NextPageUri',
    commandSample: '$uri = "https://manage.office.com/api/v1.0/$tenantId/activity/feed/subscriptions/content?contentType=Audit.SharePoint&startTime=$start&endTime=$end"\n$blobs = @()\nwhile ($uri) {\n  $r = Invoke-WebRequest -Uri $uri -Headers @{ Authorization = "Bearer $token" }\n  $blobs += ($r.Content | ConvertFrom-Json)\n  $uri = $r.Headers["NextPageUri"] | Select-Object -First 1\n}',
    commandOutputTitle: 'Sample Pagination Summary',
    commandOutputSample: 'Retrieved 428 Audit.SharePoint content blobs across 5 pages.',
    triageSteps: [
      'Ensure collector loops honor NextPageUri and download contentUri blobs concurrently with retry backoff on HTTP 429.',
      'Archive raw blobs to low-cost object storage before applying hot-tier noise suppression.',
      'Normalize URL-encoded spaces (%20) inside ObjectId and SourceFileName when correlating indicators.',
      'Route RecordType 4 and 14 plus FileDownloaded/FileSyncDownloadedFull directly into active detections.'
    ],
    verificationChecklist: [
      'Confirm collected blob counts scale consistently with business-hour traffic patterns.',
      'Verify OneDrive personal URLs appear alongside SharePoint team site URLs.',
      'Confirm DLP.All is subscribed separately for SharePoint DLP policy matches.'
    ],
    pitfalls: [
      'Skipping NextPageUri silently discards the tail of busy morning SharePoint windows.',
      'SharePoint DLP events (RecordType 11) do not travel over Audit.SharePoint—enable DLP.All.'
    ],
    faqs: [
      { q: 'Does Audit.SharePoint capture Teams channel document edits?', a: 'Yes, Teams stores channel documents in SharePoint and 1:1 chat files in OneDrive, both emitted via Audit.SharePoint.' },
      { q: 'Why do filenames contain %20 or Unicode escapes?', a: 'ObjectId URLs are percent-encoded; prefer SourceFileName or decode URL strings cleanly before regex matching.' },
      { q: 'How can teams reduce SIEM spend without blinding IR?', a: 'Keep raw JSON blobs in cheap cold storage for 180+ days while indexing high-signal downloads, deletes, and sharing links in the hot SIEM.' }
    ]
  },
  {
    slug: 'management-api-audit-entra-id-content-type',
    layoutVariant: 'hunting',
    seoTitle: 'Management API: Audit.AzureActiveDirectory Guide',
    title: 'Office 365 Management API: Audit.AzureActiveDirectory Schema',
    description: 'Compare Audit.AzureActiveDirectory API blobs against native Entra ID logs, covering Actor, Target, ExtendedProperties, and retention tradeoffs.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Audit.AzureActiveDirectory content type',
    mitreId: 'T1078',
    relatedRules: ['AV-002', 'AV-004', 'AV-005', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-09',
    updated: '2026-12-12',
    directAnswer: 'Audit.AzureActiveDirectory delivers Microsoft Entra ID directory audit events (RecordType 8) and STS logon records (RecordType 15) through the Office 365 Management Activity API. While convenient for unified ingestion and longer Purview retention, it omits select risk, Conditional Access, and non-interactive fields exclusive to native Entra Diagnostic Settings.',
    intro: [
      'Many organizations assume enabling Audit.AzureActiveDirectory provides identical depth to native Entra ID SigninLogs and AuditLogs. That gap leaves subtle blind spots around risk scores, MFA prompts, and Conditional Access policy evaluations.',
      'Combining Audit.AzureActiveDirectory with native Entra Diagnostic Settings (or Graph exports during IR) gives defenders complete identity context.'
    ],
    deepDive: [
      'Inside Audit.AzureActiveDirectory blobs, directory events use Actor, Target, and ModifiedProperties arrays, whereas STS sign-ons nest UserAgent, RequestType, and auth metadata inside ExtendedProperties and DeviceProperties. Several operation names include trailing periods (e.g., "Update user.").',
      'Non-interactive user sign-ins, Managed Identity tokens, and service principal sign-ins are absent or heavily condensed in the Management Activity API stream, making Entra Diagnostic Settings essential for full modern workload monitoring.'
    ],
    scenario: [
      'An analyst spots a suspicious RecordType 15 login for devops@contoso-demo.invalid in Audit.AzureActiveDirectory from 198.51.100.180, then pivots to native Entra SigninLogs to verify which Conditional Access policy allowed single-factor access and what riskLevelDuringSignIn fired.'
    ],
    fieldTable: [
      ['RecordType', '8 (directory) or 15 (STS logon)', 'Separates configuration vs. authentication events'],
      ['Actor[] / Target[]', 'Acting and modified Entra objects', 'Tracks role grants and app ownership changes'],
      ['ModifiedProperties[]', 'Attribute OldValue / NewValue pairs', 'Shows policy or credential edits'],
      ['ExtendedProperties[]', 'Name/Value auth details on RT 15', 'Exposes UserAgent and RequestType'],
      ['DeviceProperties[]', 'Browser, OS, and device flags', 'Highlights unmanaged endpoints'],
      ['LogonError', 'Failure code or category text', 'Flags repeated failed logins']
    ],
    comparisonTitle: 'Audit.AzureActiveDirectory vs. Native Entra Diagnostics',
    comparisonHeaders: ['Capability', 'Audit.AzureActiveDirectory', 'Entra Diagnostic Settings'],
    comparisonRows: [
      ['Interactive Sign-Ins', 'Basic RT 15 STS summary fields', 'Full CA policies, MFA details, risk scores'],
      ['Non-Interactive / Workload', 'Not fully mirrored', 'Separate tables for non-interactive & SPNs'],
      ['Purview Correlation', 'Native Id/SessionId parity with UAL', 'Requires Log Analytics or Graph join']
    ],
    jsonTitle: 'Sample Audit.AzureActiveDirectory Blob Element',
    jsonSample: '[\n  {\n    "Id": "33333333-0000-4000-8000-000000000024",\n    "CreationTime": "2026-12-09T10:19:50Z",\n    "RecordType": 15,\n    "Operation": "UserLoggedIn",\n    "Workload": "AzureActiveDirectory",\n    "UserId": "devops@contoso-demo.invalid",\n    "ClientIP": "198.51.100.180",\n    "ExtendedProperties": [\n      { "Name": "ResultStatusDetail", "Value": "Success" },\n      { "Name": "UserAgent", "Value": "curl/8.4.0" }\n    ]\n  }\n]',
    jsonWalkthrough: [
      'Even without native Entra risk fields, ExtendedProperties UserAgent "curl/8.4.0" immediately flags scripted token handling during triage.'
    ],
    commandTitle: 'Check Both Entra API Stream & Native Log Coverage',
    commandSample: 'AuditLogs\n| where TimeGenerated > ago(24h)\n| summarize NativeEntraEvents = count() by bin(TimeGenerated, 1h)\n| join kind=leftouter (\n    OfficeActivity\n    | where OfficeWorkload == "AzureActiveDirectory"\n    | summarize ApiMirrorEvents = count() by bin(TimeGenerated, 1h)\n) on TimeGenerated',
    commandOutputTitle: 'Sample Coverage Check Output',
    commandOutputSample: 'TimeGenerated        NativeEntraEvents ApiMirrorEvents\n-------------        ----------------- ---------------\n2026-12-09T10:00:00Z 482               461',
    triageSteps: [
      'Subscribe to Audit.AzureActiveDirectory for baseline Purview identity parity and historical archive.',
      'Enable Entra Diagnostic Settings to capture SigninLogs, NonInteractiveUserSignInLogs, ServicePrincipalSignInLogs, and AuditLogs.',
      'Normalize trailing periods on Operation names when writing SIEM correlation rules.',
      'Flatten ExtendedProperties and ModifiedProperties so UserAgent and secret additions are directly searchable.'
    ],
    verificationChecklist: [
      'Confirm both Management Activity API and Entra Diagnostics streams show healthy hourly volume.',
      'Verify SIEM parsers handle missing ClientIP inside select Entra directory events.',
      'Confirm privileged role and MFA mutations alert in near real time.'
    ],
    pitfalls: [
      'Relying only on Audit.AzureActiveDirectory leaves non-interactive and service principal sign-in attacks invisible.',
      'Entra Diagnostic retention depends on your configured Log Analytics or Storage Account policy, unlike default Purview retention.'
    ],
    faqs: [
      { q: 'Does Audit.AzureActiveDirectory replace Entra Diagnostic Settings?', a: 'No; pair both feeds because Entra Diagnostics exposes richer Conditional Access, risk, and non-interactive/workload sign-in tables.' },
      { q: 'Are OAuth consent grants included in Audit.AzureActiveDirectory?', a: 'Yes, RecordType 8 emits Consent to application and OAuth2PermissionGrant directory events.' },
      { q: 'Why do some RecordType 8 events show ObjectId instead of UserId?', a: 'Service principals and system operations may populate Actor/Target or ObjectId without a human UPN.' }
    ]
  },
  {
    slug: 'management-api-audit-general-content-type',
    layoutVariant: 'playbook',
    seoTitle: 'Management API: Audit.General Content Type Guide',
    title: 'Office 365 Management API: Audit.General Multi-Workload Schema',
    description: 'Parse heterogeneous workloads inside Audit.General—Teams, Power BI, Power Automate, Purview, and Defender—with RecordType routing.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Audit.General content type workloads',
    mitreId: 'T1213',
    relatedRules: ['AV-008', 'AV-010', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-09',
    updated: '2026-12-12',
    directAnswer: 'Audit.General is the catch-all Office 365 Management Activity API content type carrying every Microsoft 365 workload outside Exchange, SharePoint, Entra ID, and DLP—including Microsoft Teams, Power BI, Power Automate, Purview compliance cmdlets, Discovery, ThreatIntelligence, and Copilot/emerging services. Parsers must dynamically preserve unknown keys because schemas evolve continuously.',
    intro: [
      'Security teams occasionally disable Audit.General thinking it holds low-value miscellaneous noise, inadvertently blinding themselves to Teams guest additions, Power BI exports, Power Automate webhooks, and Defender/Purview policy tampering.',
      'Handling Audit.General cleanly requires schema-tolerant ingestion that indexes shared envelope fields while keeping workload-specific JSON searchable.'
    ],
    deepDive: [
      'Unlike fixed-schema feeds, Audit.General mixes dozens of distinct RecordType integers inside a single JSON array blob. One blob may combine MicrosoftTeams (25), PowerBIAudit (20), MicrosoftFlow (30), SecurityComplianceCenterEOPCmdlet (18), Discovery (24), and ThreatIntelligence (28).',
      'Strict relational schemas that drop unrecognized properties silently discard critical clues whenever Microsoft adds a new SaaS workload or attribute. Store the full raw object as dynamic JSON alongside promoted core columns.'
    ],
    scenario: [
      'After an account compromise, analysts verify Exchange and SharePoint look quiet—only to pull Audit.General and spot a Power Automate CreateFlow event (RecordType 30) plus a Power BI ExportReport (RecordType 20) from 203.0.113.177.'
    ],
    fieldTable: [
      ['Workload', 'Source service name string', 'Primary routing key before custom parsing'],
      ['RecordType', 'Numeric workload identifier', 'Distinguishes Teams, BI, Flow, EOP, etc.'],
      ['Operation / Activity', 'Action label (BI also emits Activity)', 'Coalesce both keys for uniform search'],
      ['UserId', 'Acting user or system identity', 'Pivot across all SaaS workloads'],
      ['ClientIP', 'Originating IP where populated', 'May be absent on async backend events'],
      ['Raw JSON column', 'Preserved full dynamic object', 'Prevents losing newly introduced attributes']
    ],
    comparisonTitle: 'Key High-Value Workloads Inside Audit.General',
    comparisonHeaders: ['Workload', 'RecordType', 'Primary Security Risk'],
    comparisonRows: [
      ['SecurityComplianceCenter', '18', 'Disabled spam, anti-phish, or DLP policies'],
      ['MicrosoftTeams', '25', 'External #EXT# guests or sideloaded bots'],
      ['PowerBI / MicrosoftFlow', '20 / 30', 'Dataset exports or webhook exfiltration'],
      ['Discovery / ThreatIntel', '24 / 28', 'Rogue eDiscovery exports or phish clicks']
    ],
    jsonTitle: 'Sample Mixed Audit.General Blob Snippet',
    jsonSample: '[\n  {\n    "Id": "44444444-0000-4000-8000-000000000001",\n    "CreationTime": "2026-12-09T14:00:01Z",\n    "RecordType": 25,\n    "Workload": "MicrosoftTeams",\n    "Operation": "AppInstalled",\n    "UserId": "pm@contoso-demo.invalid"\n  },\n  {\n    "Id": "44444444-0000-4000-8000-000000000002",\n    "CreationTime": "2026-12-09T14:02:18Z",\n    "RecordType": 20,\n    "Workload": "PowerBI",\n    "Operation": "ExportReport",\n    "UserId": "pm@contoso-demo.invalid"\n  }\n]',
    jsonWalkthrough: [
      'Two entirely different RecordType schemas share one blob; dynamic routing by RecordType and Workload preserves both payloads without ingestion errors.'
    ],
    commandTitle: 'Profile Workloads Inside Audit.General Blobs via KQL',
    commandSample: 'OfficeActivity\n| where OfficeWorkload !in ("Exchange","SharePoint","OneDrive","AzureActiveDirectory")\n| summarize EventCount = count(), DistinctOps = dcount(Operation) by OfficeWorkload, RecordType\n| sort by EventCount desc',
    commandOutputTitle: 'Sample Audit.General Inventory',
    commandOutputSample: 'OfficeWorkload           RecordType EventCount DistinctOps\n--------------           ---------- ---------- -----------\nMicrosoftTeams           25         8420       28\nPowerBI                  20         1140       14\nSecurityComplianceCenter 18         96         11',
    triageSteps: [
      'Verify Audit.General is enabled in Management Activity API subscriptions and routed to your SIEM.',
      'Profile incoming events by Workload and RecordType monthly to spot newly added M365 services.',
      'Promote shared keys (CreationTime, Workload, Operation, UserId, ClientIP) while preserving raw JSON for ad-hoc queries.',
      'Deploy targeted alerts for RecordType 18 policy edits, 24 Discovery exports, and 30 Flow creations.'
    ],
    verificationChecklist: [
      'Confirm unknown RecordType numbers never trigger pipeline drops or dead-letter failures.',
      'Verify Teams, Power BI, Flow, and Purview admin changes appear within expected lag.',
      'Confirm Activity is coalesced with Operation for Power BI analytics searches.'
    ],
    pitfalls: [
      'Disabling Audit.General to trim SIEM volume silently removes Defender/Purview policy tampering and eDiscovery monitoring.',
      'Strict typed ingestion schemas break immediately when Microsoft introduces new Audit.General properties.'
    ],
    faqs: [
      { q: 'Which API content type carries Microsoft Purview admin cmdlets?', a: 'SecurityComplianceCenterEOPCmdlet (RecordType 18) and Discovery (RecordType 24) both stream under Audit.General.' },
      { q: 'Why do some Audit.General events lack ClientIP?', a: 'Backend policy evaluations and automated service workflows do not always include caller IP addresses.' },
      { q: 'Should Audit.General be split per workload in storage?', a: 'Keeping one raw stream tagged by Workload and RecordType simplifies cross-workload timeline pivoting while allowing selective alert routing.' }
    ]
  },
  {
    slug: 'management-api-dlp-all-content-type-guide',
    layoutVariant: 'reference',
    seoTitle: 'Management API: DLP.All Setup & Parsing Guide',
    title: 'Office 365 Management API: DLP.All Content Type Setup & Parsing',
    description: 'Configure ActivityFeed.ReadDlp and parse DLP.All content blobs for Exchange, SharePoint, OneDrive, and Endpoint DLP policy matches.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'DLP.All content type Management API',
    mitreId: 'T1567',
    relatedRules: ['AV-008', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-13',
    directAnswer: 'DLP.All is the dedicated Office 365 Management Activity API content type for unified Microsoft Purview Data Loss Prevention events across Exchange, SharePoint, OneDrive, Teams, and Endpoints. It requires the separate ActivityFeed.ReadDlp application permission and emits nested PolicyDetails arrays alongside workload-specific metadata sub-objects.',
    intro: [
      'Because DLP policy matches contain sensitive classification metadata, Microsoft isolates them from standard Audit.Exchange and Audit.SharePoint streams behind a dedicated permission boundary.',
      'Misconfiguring ActivityFeed.ReadDlp or forgetting to start the DLP.All subscription leaves SOC teams flying blind on outbound data leaks.'
    ],
    deepDive: [
      'Unlike ActivityFeed.Read, granting ActivityFeed.ReadDlp requires explicit administrator consent on the Entra app registration calling manage.office.com. Once enabled, blobs include ComplianceDLPExchange (13), ComplianceDLPSharePoint (11), and newer Teams/Endpoint DLP schemas under unified PolicyDetails arrays.',
      'Parsers should treat PolicyDetails[].Rules[].Actions and SensitiveInfoTypeData[] as repeating arrays so multi-policy matches never truncate secondary rules or high-severity classifiers.'
    ],
    scenario: [
      'A SOC deploys a custom SIEM collector requesting Audit.* feeds successfully, yet receives zero DLP alerts for a month until an audit reveals ActivityFeed.ReadDlp was missing from the Entra app manifest, blocking subscriptions/start?contentType=DLP.All with HTTP 403.'
    ],
    fieldTable: [
      ['ActivityFeed.ReadDlp', 'Dedicated Entra app permission for DLP', 'Missing scope causes 403 on DLP.All calls'],
      ['Workload', 'DLP workload source name', 'Separates Exchange, SharePoint, and Endpoint'],
      ['PolicyDetails[]', 'Matched policies, rules, and severity', 'Loop all entries for multi-rule hits'],
      ['ExceptionInfo', 'User justification on override', 'Review unexpected or repeated bypasses'],
      ['ExchangeMetaData', 'Mail headers on Exchange DLP hits', 'Contains From, To, Subject, MessageID'],
      ['SharePointMetaData', 'File path details on SPO/OD hits', 'Contains FileName and FilePathUrl']
    ],
    comparisonTitle: 'Audit.* vs. DLP.All Permissions & Contents',
    comparisonHeaders: ['Feed', 'Required Scope', 'Primary Payload'],
    comparisonRows: [
      ['Audit.Exchange / SharePoint', 'ActivityFeed.Read', 'Operational cmdlets, reads, downloads, shares'],
      ['DLP.All', 'ActivityFeed.ReadDlp', 'Unified Purview DLP rule matches and overrides'],
      ['Audit.General', 'ActivityFeed.Read', 'DLP policy config edits (RecordType 18)']
    ],
    jsonTitle: 'Sample DLP.All Content Blob Object',
    jsonSample: '[\n  {\n    "Id": "55555555-0000-4000-8000-000000000026",\n    "CreationTime": "2026-12-10T11:20:09Z",\n    "RecordType": 11,\n    "Workload": "ComplianceDLPSharePoint",\n    "Operation": "DlpRuleMatch",\n    "UserId": "hr@contoso-demo.invalid",\n    "PolicyDetails": [\n      {\n        "PolicyName": "HR Records Policy",\n        "Rules": [{ "RuleName": "External Share Alert", "Severity": "High", "Actions": ["NotifyUser"] }]\n      }\n    ]\n  }\n]',
    jsonWalkthrough: [
      'A single DLP.All blob unifies Exchange, SharePoint, and other DLP hits; inspect Workload to extract the matching metadata object cleanly.'
    ],
    commandTitle: 'Enable DLP.All Subscription & Test Blob Retrieval',
    commandSample: 'curl -sS -X POST -H "Authorization: Bearer $DLP_TOKEN" \\\n  "https://manage.office.com/api/v1.0/$TENANT_ID/activity/feed/subscriptions/start?contentType=DLP.All"\n\ncurl -sS -H "Authorization: Bearer $DLP_TOKEN" \\\n  "https://manage.office.com/api/v1.0/$TENANT_ID/activity/feed/subscriptions/content?contentType=DLP.All&startTime=$START&endTime=$END"',
    commandOutputTitle: 'Sample DLP.All Enabled Output',
    commandOutputSample: '{"contentType":"DLP.All","status":"enabled","webhook":null}',
    triageSteps: [
      'Verify Entra app consent includes ActivityFeed.ReadDlp in addition to ActivityFeed.Read.',
      'Start the DLP.All subscription and validate fresh test events arrive after triggering a safe test rule.',
      'Normalize PolicyDetails[] arrays to surface highest Severity, Actions, and override justifications.',
      'Correlate DLP matches against RecordType 6/14 (files) or message trace (email) to verify actual exposure.'
    ],
    verificationChecklist: [
      'Confirm DLP.All returns HTTP 200 rather than 401/403 during token renewal.',
      'Verify policy match counts in SIEM align with Purview DLP Activity Explorer totals.',
      'Confirm raw sensitive strings are absent from logs while classifier counts remain intact.'
    ],
    pitfalls: [
      'Many organizations grant ActivityFeed.Read to a collector and overlook ActivityFeed.ReadDlp entirely.',
      'Policy changes themselves emit inside Audit.General (RecordType 18), not DLP.All.'
    ],
    faqs: [
      { q: 'Why does Microsoft separate DLP.All behind its own permission?', a: 'DLP events reveal what sensitive data types exist across departments, so least-privilege access separates compliance telemetry from routine activity logs.' },
      { q: 'Does DLP.All include Endpoint DLP alerts?', a: 'Depending on licensing and Purview configuration, supported DLP workloads emit through DLP.All or Defender/Purview Activity Explorer.' },
      { q: 'What happens if an app holds both ActivityFeed.Read and ReadDlp?', a: 'One bearer token can poll all five Management Activity API content types cleanly.' }
    ]
  },
  {
    slug: 'microsoft-graph-auditlogquery-async-export-guide',
    layoutVariant: 'walkthrough',
    seoTitle: 'Graph auditLogQuery Async Export Guide',
    title: 'Microsoft Graph auditLogQuery: Async Unified Audit Log Export API',
    description: 'Automate Purview Unified Audit Log exports using Microsoft Graph /security/auditLog/queries async jobs, polling, and least-privilege scopes.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Microsoft Graph auditLogQuery API',
    mitreId: 'T1530',
    relatedRules: ['AV-001', 'AV-007', 'AV-010'],
    readTime: '8 min read',
    published: '2026-12-11',
    updated: '2026-12-14',
    directAnswer: 'Microsoft Graph’s auditLogQuery API under /v1.0/security/auditLog/queries provides an asynchronous REST alternative to PowerShell Search-UnifiedAuditLog. Callers POST filter criteria to create a search job, poll GET /{id} until status reaches succeeded, and paginate GET /{id}/records using @odata.nextLink with AuditLogsQuery.Read.All or granular per-workload scopes.',
    intro: [
      'Exchange PowerShell sessions suffer from interactive auth prompts, module churn, and fragile 50,000-row ReturnLargeSet loops during major incident response exports.',
      'Microsoft Graph auditLogQuery brings cloud-native, job-based REST exports with server-side filters and least-privilege per-service permissions—ideal for SOAR automation and headless IR tooling.'
    ],
    deepDive: [
      'Creating a query accepts filterStartDateTime, filterEndDateTime (UTC), recordTypeFilters, operationFilters, serviceFilters, userPrincipalNameFilters, ipAddressFilters, objectIdFilters, and keywordFilter. The API returns a GUID and transitions status across notStarted, running, succeeded, failed, or cancelled.',
      'Granular permissions let defenders restrict automation apps to specific workloads—such as AuditLogsQuery-Exchange.Read.All or AuditLogsQuery-Entra.Read.All—instead of blanket AuditLogsQuery.Read.All tenant access.'
    ],
    scenario: [
      'A SOC automates breach-window pulls for compromised user vp@contoso-demo.invalid via Graph auditLogQuery, filtering seven days across exchangeItemAggregated and azureActiveDirectoryStsLogon. Polling completes in 90 seconds and streams clean JSON pages via @odata.nextLink with zero PowerShell timeouts.'
    ],
    fieldTable: [
      ['POST /security/auditLog/queries', 'Creates an async audit search job', 'Avoids client timeout on large windows'],
      ['status', 'Job lifecycle state value', 'Wait for succeeded before fetching records'],
      ['recordTypeFilters', 'String enum array of RecordTypes', 'Shrinks server scan size dramatically'],
      ['ipAddressFilters', 'Server-side source IP filter list', 'Fast pivot on attacker indicator IP'],
      ['@odata.nextLink', 'Pagination cursor for /records', 'Loop until omitted to prevent truncation'],
      ['AuditLogsQuery.Read.All', 'Global Graph read scope', 'Prefer workload-specific scopes when possible']
    ],
    comparisonTitle: 'Search-UnifiedAuditLog vs. Graph auditLogQuery',
    comparisonHeaders: ['Feature', 'PowerShell Cmdlet', 'Graph auditLogQuery'],
    comparisonRows: [
      ['Execution Model', 'Synchronous paged session (ReturnLargeSet)', 'Asynchronous background job + REST polling'],
      ['Headless Automation', 'Requires ExchangeOnlineManagement module', 'Standard HTTPS OAuth REST from any language'],
      ['Permissions Model', 'Purview/Exchange admin RBAC roles', 'Global or per-workload Graph scopes']
    ],
    jsonTitle: 'Sample POST Body for /v1.0/security/auditLog/queries',
    jsonSample: '{\n  "displayName": "IR-2026-12-11-Mailbox-Check",\n  "filterStartDateTime": "2026-12-04T00:00:00Z",\n  "filterEndDateTime": "2026-12-11T23:59:59Z",\n  "recordTypeFilters": ["exchangeItemAggregated", "azureActiveDirectoryStsLogon"],\n  "userPrincipalNameFilters": ["vp@contoso-demo.invalid"]\n}',
    jsonWalkthrough: [
      'Notice recordTypeFilters uses camelCase enum strings rather than raw integers, and timestamps must specify explicit UTC Z offsets.'
    ],
    commandTitle: 'Create & Poll an auditLogQuery Job with curl',
    commandSample: 'curl -sS -X POST -H "Authorization: Bearer $GRAPH_TOKEN" -H "Content-Type: application/json" \\\n  -d @query.json "https://graph.microsoft.com/v1.0/security/auditLog/queries"\n\ncurl -sS -H "Authorization: Bearer $GRAPH_TOKEN" \\\n  "https://graph.microsoft.com/v1.0/security/auditLog/queries/$QUERY_ID"\n\ncurl -sS -H "Authorization: Bearer $GRAPH_TOKEN" \\\n  "https://graph.microsoft.com/v1.0/security/auditLog/queries/$QUERY_ID/records"',
    commandOutputTitle: 'Sample Job Status JSON Response',
    commandOutputSample: '{"id":"66666666-0000-4000-8000-000000000027","status":"succeeded","displayName":"IR-2026-12-11-Mailbox-Check"}',
    triageSteps: [
      'Grant least-privilege AuditLogsQuery-*.Read.All permissions to the IR automation app.',
      'Submit tightly scoped UTC search jobs filtered by user, IP, or recordTypeFilters.',
      'Poll the job endpoint with exponential backoff until status equals succeeded.',
      'Follow every @odata.nextLink cursor on /records and store raw JSON lines locally.'
    ],
    verificationChecklist: [
      'Confirm query status is succeeded and no @odata.nextLink page was skipped.',
      'Verify saved JSONL output loads cleanly in local analysis tooling.',
      'Delete temporary completed search jobs containing sensitive filters when no longer needed.'
    ],
    pitfalls: [
      'Broad multi-month unfiltered jobs can run for hours or hit tenant concurrency limits; partition searches by user or week.',
      'Check whether your organization has granted tenant-wide AuditLogsQuery.Read.All or service-specific scopes—mismatched scopes return HTTP 403.'
    ],
    faqs: [
      { q: 'Does Graph auditLogQuery replace the Management Activity API?', a: 'They complement each other: Management Activity API suits continuous 7-day streaming, while auditLogQuery suits targeted historical or IR pulls.' },
      { q: 'Can auditLogQuery search further back than 7 days?', a: 'Yes, it searches the full Purview Unified Audit Log retention window configured for your tenant.' },
      { q: 'Why does /records return empty right after POST?', a: 'Jobs execute asynchronously; wait until GET /{id} reports status "succeeded" before reading /records.' }
    ]
  },
  {
    slug: 'decoding-auditdata-extendedproperties-arrays',
    layoutVariant: 'hunting',
    seoTitle: 'Decoding AuditData ExtendedProperties Arrays',
    title: 'Decoding AuditData ExtendedProperties Name/Value Arrays in Purview',
    description: 'Flatten and interpret Purview AuditData ExtendedProperties arrays to extract UserAgent, RequestType, auth details, and client markers.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'AuditData ExtendedProperties parsing',
    mitreId: 'T1078',
    relatedRules: ['AV-003', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-15',
    directAnswer: 'ExtendedProperties inside Purview AuditData JSON is a heterogeneous array of {Name, Value} objects—heavily used by Entra ID (RecordType 8 and 15) to store UserAgent, RequestType, ResultStatusDetail, and client protocol strings. Promoting each element into a semantic column avoids brittle index lookups like ExtendedProperties[0].Value.',
    intro: [
      'Many high-signal phishing and token-replay clues never sit at the top level of AuditData. Instead, Entra ID tucks UserAgent, redirect clues, and auth status details inside ExtendedProperties arrays whose element order changes across requests.',
      'Analysts who hardcode array index 0 or run raw substring searches routinely misread fields or miss automated HTTP client strings.'
    ],
    deepDive: [
      'Each entry holds two string keys: Name and Value. Common Name values on RecordType 15 include UserAgent, RequestType, ResultStatusDetail, KeepMeSignedInDisabled, and UserAuthenticationMethod. On RecordType 8, ExtendedProperties may contain correlation hints or target client context.',
      'Because array ordering is non-deterministic, reliable parsers transform ExtendedProperties into a keyed map (e.g., AuditData.ExtendedProperties.UserAgent). Handle duplicate Name keys safely by concatenating or converting to arrays rather than overwriting silently.'
    ],
    scenario: [
      'Checking a suspect RecordType 15 login for finance@contoso-demo.invalid, an analyst sees only "UserLoggedIn" in flat Excel columns. Promoting ExtendedProperties exposes UserAgent "axios/1.7.7" at index 2—shifted from index 0—immediately confirming scripted replay.'
    ],
    fieldTable: [
      ['ExtendedProperties.UserAgent', 'HTTP client string recorded by Entra STS', 'Scripted library or spoofed legacy browser'],
      ['ExtendedProperties.RequestType', 'STS/OAuth flow category string', 'Unusual legacy auth or token endpoint'],
      ['ExtendedProperties.ResultStatusDetail', 'Granular sign-in outcome text', 'Interrupted, blocked, or MFA error nuance'],
      ['ExtendedProperties.UserAuthenticationMethod', 'Auth method code if present', 'Legacy password flow without strong MFA'],
      ['ExtendedProperties.KeepMeSignedInDisabled', 'Session persistence flag', 'Policy context during token review'],
      ['Duplicate Name handling', 'Parser guard for repeated keys', 'Concatenate values rather than overwriting']
    ],
    comparisonTitle: 'Index-Based Parsing vs. Semantic Key Promotion',
    comparisonHeaders: ['Method', 'Reliability', 'Searchability'],
    comparisonRows: [
      ['Array Index ([0].Value)', 'Fragile; order shifts across tenants and flows', 'Mixes different fields in one column'],
      ['Raw Substring Regex', 'Prone to false matches across JSON keys', 'Slow and breaks on escaped quotes'],
      ['Name/Value Key Map', 'Stable regardless of element order', 'Clean column filters and exact IOC joins']
    ],
    jsonTitle: 'Sample ExtendedProperties Array Inside AuditData',
    jsonSample: '{\n  "Operation": "UserLoggedIn",\n  "RecordType": 15,\n  "ClientIP": "203.0.113.12",\n  "ExtendedProperties": [\n    { "Name": "ResultStatusDetail", "Value": "Success" },\n    { "Name": "RequestType", "Value": "OAuth2:Token" },\n    { "Name": "UserAgent", "Value": "axios/1.7.7" }\n  ]\n}',
    jsonWalkthrough: [
      'Promoting every {Name, Value} pair turns the array into predictable columns: Ext.ResultStatusDetail, Ext.RequestType, and Ext.UserAgent.'
    ],
    commandTitle: 'Promote ExtendedProperties to Hashtable in PowerShell',
    commandSample: 'function Expand-ExtProps($ad) {\n  $map = @{}\n  foreach ($ep in ($ad.ExtendedProperties | Where-Object { $_ })) {\n    $map[$ep.Name] = if ($map.ContainsKey($ep.Name)) { "$($map[$ep.Name]); $($ep.Value)" } else { $ep.Value }\n  }\n  [PSCustomObject]@{ Time=$ad.CreationTime; User=$ad.UserId; IP=$ad.ClientIP; UA=$map["UserAgent"]; Req=$map["RequestType"] }\n}',
    commandOutputTitle: 'Sample Normalized Output',
    commandOutputSample: 'Time                 User                          IP            UA          Req\n----                 ----                          --            --          ---\n2026-12-12T08:05:11Z finance@contoso-demo.invalid  203.0.113.12  axios/1.7.7 OAuth2:Token',
    triageSteps: [
      'Unpack AuditData JSON and iterate ExtendedProperties dynamically by Name rather than array index.',
      'Guard against null arrays (some operations omit ExtendedProperties) and duplicate Name collisions.',
      'Normalize promoted UserAgent strings and hunt for scripting libraries or outdated browser signatures.',
      'Compare RequestType and ResultStatusDetail distributions against healthy user baselines.'
    ],
    verificationChecklist: [
      'Confirm zero rows throw null-reference exceptions when ExtendedProperties is absent.',
      'Verify duplicate Name keys preserve all values instead of silently dropping earlier items.',
      'Confirm UserAgent column aligns cleanly across both RecordType 8 and 15.'
    ],
    pitfalls: [
      'Hardcoding ExtendedProperties[0] as UserAgent silently assigns RequestType or ResultStatusDetail to the wrong column.',
      'Some client tools redact or omit UserAgent entirely, so absence does not guarantee interactive browser use.'
    ],
    faqs: [
      { q: 'Why does Microsoft use {Name, Value} arrays instead of flat JSON keys?', a: 'Dynamic Name/Value lists let Entra and Exchange evolve optional telemetry attributes without breaking strict static XML/JSON contract schemas.' },
      { q: 'Does ExtendedProperties appear on SharePoint events?', a: 'No, SharePoint typically uses top-level properties like UserAgent plus EventData rather than ExtendedProperties arrays.' },
      { q: 'How does AuditVane flatten ExtendedProperties?', a: 'When all array elements carry Name and Value keys, AuditVane automatically promotes them into dotted keys such as AuditData.ExtendedProperties.UserAgent.' }
    ]
  },
  {
    slug: 'decoding-auditdata-parameters-name-value-pairs',
    layoutVariant: 'playbook',
    seoTitle: 'Decoding AuditData Parameters Name/Value Lists',
    title: 'Decoding AuditData Parameters Arrays in Exchange & Purview Logs',
    description: 'Flatten Purview AuditData Parameters Name/Value arrays from Exchange and Purview cmdlets to surface rule targets, forwarding, and flags.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'AuditData Parameters Name Value pairs',
    mitreId: 'T1098',
    relatedRules: ['AV-001', 'AV-008', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-15',
    directAnswer: 'The Parameters array inside Exchange (RecordType 1, 2) and Purview cmdlet (RecordType 18) AuditData payloads captures every supplied argument as a {Name, Value} object. Flattening Parameters exposes exact destinations, forwarding addresses, MoveToFolder values, and boolean suppression flags hidden from top-level CSV columns.',
    intro: [
      'Knowing that Set-Mailbox or New-InboxRule ran tells you almost nothing until you inspect the arguments passed to the cmdlet. Purview packs those flags inside the Parameters array.',
      'Transforming Parameters into named columns instantly separates benign display-name tweaks from covert external redirects or disabled audit flags.'
    ],
    deepDive: [
      'Exchange serializes cmdlet parameters as stringified Name/Value pairs—even booleans ("True"/"False") and multi-value recipient lists. On RecordType 1 and 18, Parameter names match official PowerShell parameter labels like MoveToFolder, BlindCopyTo, ForwardingSmtpAddress, MarkAsRead, and AutoForwardingMode.',
      'Watch for long parameter lists or duplicate keys when multi-argument commands are logged. Preserve semicolon-joined duplicates and never coerce string "False" into a truthy JS/Python value during automated rules.'
    ],
    scenario: [
      'A triage script sees New-InboxRule for exec@contoso-demo.invalid and flags it only after promoting Parameters to reveal MoveToFolder "RSS Feeds", MarkAsRead "True", and DeleteMessage "False"—pinpointing classic BEC email hiding.'
    ],
    fieldTable: [
      ['Parameters.MoveToFolder', 'Destination folder for rule action', 'RSS Feeds, Conversation History, or Deleted Items'],
      ['Parameters.ForwardTo / RedirectTo', 'Rule forwarding recipient list', 'External domain or unapproved personal email'],
      ['Parameters.ForwardingSmtpAddress', 'Mailbox-level auto-forward target', 'Silent copy outside org boundary'],
      ['Parameters.MarkAsRead', 'Marks matched incoming mail read', 'Hides vendor alerts from mailbox owner'],
      ['Parameters.StopProcessingRules', 'Halts downstream rule evaluation', 'Often paired with stealth hiding rules'],
      ['Parameters.AutoForwardingMode', 'Outbound spam policy forwarding flag', 'Toggled to On before exfiltration']
    ],
    comparisonTitle: 'Raw Cmdlet Name vs. Promoted Parameters Insight',
    comparisonHeaders: ['Cmdlet', 'Benign Parameters', 'High-Risk Parameters'],
    comparisonRows: [
      ['New-InboxRule', 'Move newsletters to Reading folder', 'MoveToFolder=RSS Feeds + MarkAsRead=True'],
      ['Set-Mailbox', 'Update Office phone or DisplayName', 'ForwardingSmtpAddress set externally'],
      ['Set-AdminAuditLogConfig', 'Adjust documented admin view', 'UnifiedAuditLogIngestionEnabled=False']
    ],
    jsonTitle: 'Sample Cmdlet Parameters Array in AuditData',
    jsonSample: '{\n  "Operation": "New-InboxRule",\n  "RecordType": 1,\n  "UserId": "exec@contoso-demo.invalid",\n  "Parameters": [\n    { "Name": "Name", "Value": ".." },\n    { "Name": "MoveToFolder", "Value": "RSS Feeds" },\n    { "Name": "MarkAsRead", "Value": "True" },\n    { "Name": "StopProcessingRules", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'Because boolean values arrive as strings ("True"), comparison logic should match case-insensitively on text rather than trusting raw truthiness.'
    ],
    commandTitle: 'Flatten Parameters Safely in Python',
    commandSample: 'import json\nad = json.loads(row["AuditData"])\nparams = {}\nfor p in ad.get("Parameters") or []:\n    k, v = p.get("Name", ""), p.get("Value", "")\n    params[k] = f"{params[k]}; {v}" if k in params else v\nprint(ad.get("Operation"), params.get("MoveToFolder"), params.get("MarkAsRead"))',
    commandOutputTitle: 'Sample Extracted Parameters Output',
    commandOutputSample: 'New-InboxRule RSS Feeds True',
    triageSteps: [
      'Promote Parameters[] into Param.<Name> columns while preserving duplicate entries via delimiters.',
      'Handle string booleans case-insensitively ("true" vs "True") in hunting scripts.',
      'Filter specifically for MoveToFolder, ForwardTo, RedirectTo, ForwardingSmtpAddress, and MarkAsRead.',
      'Export neutralized spreadsheet columns since attacker-controlled rule names can start with formula characters (=, +, -, @).'
    ],
    verificationChecklist: [
      'Confirm attacker-chosen rule names starting with = or @ are escaped before Excel review.',
      'Verify multi-value recipient arguments are preserved rather than overwritten.',
      'Confirm string "False" does not falsely trigger truthy alerting checks.'
    ],
    pitfalls: [
      'Testing bool(params.get("MarkAsRead")) in Python evaluates True even when the value is the string "False".',
      'Some client-created OWA rules emit UpdateInboxRules inside RecordType 2 with slightly different nested formatting than RecordType 1.'
    ],
    faqs: [
      { q: 'Are Parameters keys identical across all Exchange cmdlets?', a: 'No; keys reflect the actual flags passed to each cmdlet, so sparse flattening creates columns dynamically per dataset.' },
      { q: 'Why do rule names sometimes look like ".." or whitespace?', a: 'Attackers pick minimal or blank names to obscure stealth rules during casual Outlook rule inspection.' },
      { q: 'Should I sanitize Parameters.Name before opening in Excel?', a: 'Yes—attacker-supplied rule names are untrusted text and can trigger spreadsheet formula injection if unescaped.' }
    ]
  },
  {
    slug: 'decoding-auditdata-operationproperties-fields',
    layoutVariant: 'reference',
    seoTitle: 'Decoding AuditData OperationProperties Fields',
    title: 'Decoding AuditData OperationProperties Fields in MailItemsAccessed',
    description: 'Interpret Purview AuditData OperationProperties Name/Value pairs such as MailAccessType (Bind vs Sync) and IsThrottled for breach scoping.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'AuditData OperationProperties MailAccessType',
    mitreId: 'T1114',
    relatedRules: ['AV-007'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-16',
    directAnswer: 'OperationProperties is a {Name, Value} array inside Purview AuditData—most notably on Exchange MailItemsAccessed (RecordType 50)—carrying execution metadata like MailAccessType (Bind vs. Sync) and IsThrottled. Flattening OperationProperties determines whether an intruder read specific messages or synchronized entire folders, and whether audit logging hit throttling caps.',
    intro: [
      'When legal teams ask whether a compromised executive mailbox suffered full-inbox exposure or merely a single opened email, OperationProperties holds the decisive metadata.',
      'Skipping OperationProperties leaves analysts guessing from raw Operation names alone, risking inaccurate regulatory breach notifications.'
    ],
    deepDive: [
      'MailAccessType reports "Bind" when a client opens or accesses individual message items, versus "Sync" when a mail client or automated tool synchronizes a folder batch. IsThrottled flips to "True" when a mailbox generates too many access events inside a window—signaling Exchange suppressed detailed per-item records to protect service stability.',
      'Other Exchange and Purview operations occasionally populate extra OperationProperties entries for access context or client sub-actions; always iterate the full array by Name rather than assuming fixed keys.'
    ],
    scenario: [
      'Legal review of a compromised mailbox belonging to counsel@contoso-demo.invalid inspects OperationProperties across 40 MailItemsAccessed records. Finding MailAccessType "Sync" paired with IsThrottled "True" forces responders to treat the entire mailbox folder as potentially exposed.'
    ],
    fieldTable: [
      ['OperationProperties.MailAccessType', 'Bind (item) vs. Sync (folder) read mode', 'Sync implies wide folder exposure'],
      ['OperationProperties.IsThrottled', 'True when Exchange throttled item logging', 'True means unseen reads may exist'],
      ['Folders[].Path', 'Mailbox folders accessed during event', 'Inbox, Sent Items, or Archive targets'],
      ['Folders[].FolderItems[]', 'Message IDs listed on Bind events', 'Exact proof of individual read messages'],
      ['ClientIPAddress', 'IP executing the mailbox access', 'Matches compromised Entra session IP'],
      ['ClientInfoString', 'Client tag (OWA, REST, IMAP, etc.)', 'Highlights protocol used for collection']
    ],
    comparisonTitle: 'Bind vs. Sync & Throttling Implications',
    comparisonHeaders: ['Combination', 'What It Proves', 'Breach Scoping Action'],
    comparisonRows: [
      ['Bind + IsThrottled=False', 'Listed InternetMessageIds accessed individually', 'Scope affected items from FolderItems'],
      ['Sync + IsThrottled=False', 'Folder sync occurred during session', 'Treat synced folder contents as exposed'],
      ['Any + IsThrottled=True', 'Logging threshold exceeded', 'Escalate conservatively; assume broad access']
    ],
    jsonTitle: 'Sample OperationProperties Array on RecordType 50',
    jsonSample: '{\n  "Operation": "MailItemsAccessed",\n  "RecordType": 50,\n  "MailboxOwnerUPN": "counsel@contoso-demo.invalid",\n  "OperationProperties": [\n    { "Name": "MailAccessType", "Value": "Sync" },\n    { "Name": "IsThrottled", "Value": "True" }\n  ],\n  "Folders": [{ "Path": "\\\\Inbox" }]\n}',
    jsonWalkthrough: [
      'When Sync occurs with IsThrottled "True", Folders may omit full FolderItems lists—making OperationProperties indispensable for accurate incident reporting.'
    ],
    commandTitle: 'Summarize MailAccessType & Throttling in KQL',
    commandSample: 'OfficeActivity\n| where Operation == "MailItemsAccessed"\n| extend Props = todynamic(OperationProperties)\n| mv-apply p = Props on (\n    summarize MailAccessType = take_anyif(tostring(p.Value), p.Name == "MailAccessType"),\n              IsThrottled = take_anyif(tostring(p.Value), p.Name == "IsThrottled")\n  )\n| summarize Events = count() by UserId, ClientIP, MailAccessType, IsThrottled',
    commandOutputTitle: 'Sample Scoping Matrix',
    commandOutputSample: 'UserId                         ClientIP       MailAccessType IsThrottled Events\n------                         --------       -------------- ----------- ------\ncounsel@contoso-demo.invalid   203.0.113.199  Sync           True        40',
    triageSteps: [
      'Promote OperationProperties[] into dotted columns during AuditData flattening.',
      'Separate Bind events (extracting exact FolderItems IDs) from Sync events across the suspect IP and SessionId.',
      'Flag any IsThrottled=True window immediately for conservative exposure escalation.',
      'Document client protocol context via ClientInfoString alongside Entra login timestamps.'
    ],
    verificationChecklist: [
      'Confirm legal and privacy summaries explicitly mention IsThrottled status where True.',
      'Verify MailAccessType extraction handles both Bind and Sync records without null errors.',
      'Confirm Sync sessions correlate directly to verified compromised SessionIds rather than corporate laptops.'
    ],
    pitfalls: [
      'Healthy Outlook desktop and mobile apps continuously emit MailAccessType=Sync; correlate by ClientIP and SessionId before assuming theft.',
      'Treating IsThrottled=True as "no items listed so nothing read" is a severe breach-scoping error.'
    ],
    faqs: [
      { q: 'Does Bind prove a human visually read the email?', a: 'It indicates an access call retrieved or opened the item via the mail client or API—not necessarily human eyes, though strong evidence of programmatic or user access.' },
      { q: 'What triggers IsThrottled=True?', a: 'High mailbox read volume exceeding Microsoft’s per-mailbox logging ceiling causes temporary suppression of granular MailItemsAccessed records.' },
      { q: 'Are OperationProperties present only on RecordType 50?', a: 'MailItemsAccessed is the most prominent consumer, though select other Exchange operations also use OperationProperties for key/value context.' }
    ]
  },
  {
    slug: 'decoding-auditdata-modifiedproperties-old-new',
    layoutVariant: 'walkthrough',
    seoTitle: 'Decoding AuditData ModifiedProperties Changes',
    title: 'Decoding AuditData ModifiedProperties OldValue & NewValue Deltas',
    description: 'Parse Purview AuditData ModifiedProperties arrays to inspect exact before/after changes on Entra ID roles, MFA, apps, and Conditional Access.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'AuditData ModifiedProperties OldValue NewValue',
    mitreId: 'T1098',
    relatedRules: ['AV-004', 'AV-005', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-14',
    updated: '2026-12-17',
    directAnswer: 'ModifiedProperties inside Entra ID RecordType 8 AuditData records captures exact attribute-level before-and-after deltas using Name, OldValue, and NewValue fields. Flattening these arrays reveals which role was granted, what OAuth scope expanded, which MFA method changed, or how a Conditional Access policy weakened—often with double-encoded JSON strings inside values.',
    intro: [
      'An alert reading "Update policy" or "Update user" rarely explains operational impact. ModifiedProperties supplies the forensic diff needed to prove whether an administrator fixed a typo or exempted an attacker’s IP from MFA.',
      'Working with ModifiedProperties effectively requires handling nested JSON-within-strings and array elements whose schemas vary by Entra operation.'
    ],
    deepDive: [
      'Each item in ModifiedProperties carries Name, OldValue, and NewValue. Crucially, Entra frequently serializes complex structures—such as StrongAuthenticationUserDetails, PolicyDetails, or IncludedUpdatedProperties—as escaped JSON strings inside OldValue and NewValue, requiring a secondary JSON parse to diff reliably.',
      'Comparing OldValue against NewValue distinguishes additive backdoors (empty OldValue, populated NewValue) from destructive tampering (populated OldValue, blank or weakened NewValue).'
    ],
    scenario: [
      'Reviewing an "Update policy" entry under RecordType 8 for sec-admin@contoso-demo.invalid from 198.51.100.71, analysts double-parse ModifiedProperties.NewValue and uncover a Conditional Access JSON blob adding an excluded location—proving MFA enforcement was bypassed.'
    ],
    fieldTable: [
      ['ModifiedProperties[].Name', 'Directory attribute name changed', 'Role.DisplayName, PolicyDetails, or StrongAuth'],
      ['ModifiedProperties[].OldValue', 'Prior attribute value (often stringified JSON)', 'Shows baseline before tampering'],
      ['ModifiedProperties[].NewValue', 'Updated attribute value (often stringified JSON)', 'Reveals added role, scope, or exemption'],
      ['IncludedUpdatedProperties', 'Summary list of touched attributes', 'Quick filter before deep JSON diff'],
      ['Target[].Type', 'Modified directory object category', 'Confirms User, Role, Policy, or App'],
      ['Operation', 'Parent Entra mutation label', 'Determines expected ModifiedProperties keys']
    ],
    comparisonTitle: 'OldValue vs. NewValue Diff Signatures',
    comparisonHeaders: ['Change Pattern', 'OldValue State', 'NewValue State'],
    comparisonRows: [
      ['Added Backdoor / Grant', 'Empty string or null', 'New role, secret metadata, or OAuth scope'],
      ['Removed Security Control', 'Populated MFA method or policy rule', 'Empty or reduced enforcement state'],
      ['Policy Scope Weakening', 'Strict include/exclude baseline', 'Expanded exclusion group or location']
    ],
    jsonTitle: 'Sample ModifiedProperties With Double-Encoded JSON',
    jsonSample: '{\n  "Operation": "Update policy",\n  "RecordType": 8,\n  "UserId": "sec-admin@contoso-demo.invalid",\n  "ModifiedProperties": [\n    {\n      "Name": "ConditionalAccessPolicy",\n      "OldValue": "{\\"state\\":\\"enabled\\"}",\n      "NewValue": "{\\"state\\":\\"enabledForReportingButNotEnforced\\"}"\n    }\n  ]\n}',
    jsonWalkthrough: [
      'ConditionalAccessPolicy switches from "enabled" to report-only inside escaped strings; secondary JSON parsing turns policy tampering into structured diff keys.'
    ],
    commandTitle: 'Extract ModifiedProperties Diffs in PowerShell',
    commandSample: 'Import-Csv .\\rt8_audit.csv |\n  ForEach-Object {\n    $d = $_.AuditData | ConvertFrom-Json\n    foreach ($mp in $d.ModifiedProperties) {\n      [PSCustomObject]@{ Time=$d.CreationTime; Op=$d.Operation; Attr=$mp.Name; Old=$mp.OldValue; New=$mp.NewValue }\n    }\n  } | Format-Table -AutoSize',
    commandOutputTitle: 'Sample Attribute Diff Table',
    commandOutputSample: 'Time                 Op            Attr                    Old                   New\n----                 --            ----                    ---                   ---\n2026-12-14T15:11:02Z Update policy ConditionalAccessPolicy {"state":"enabled"}   {"state":"enabledForReportingButNotEnforced"}',
    triageSteps: [
      'Unroll ModifiedProperties entries one row per attribute or flatten by Name to inspect exact changes.',
      'Attempt a secondary JSON parse on OldValue and NewValue when strings begin with { or [.',
      'Prioritize changes involving state transitions (enabled -> disabled/report-only), roles, MFA info, and OAuth permissions.',
      'Use OldValue snapshots directly to guide verified rollback of unauthorized policy edits.'
    ],
    verificationChecklist: [
      'Confirm rollback actions emit fresh RecordType 8 entries matching the original safe OldValue.',
      'Verify double-encoded strings are handled cleanly without breaking CSV export columns.',
      'Confirm zero unrecognized exclusions remain in Conditional Access policies.'
    ],
    pitfalls: [
      'Opening raw ModifiedProperties strings in Excel often hits the 32,767-character cell limit on large Conditional Access policies.',
      'Secret additions log metadata (key IDs, expiry dates) rather than actual client secret plaintext values.'
    ],
    faqs: [
      { q: 'Does ModifiedProperties show added plaintext client secrets?', a: 'No; Entra records key descriptions, identifiers, and validity dates—never the raw secret value itself.' },
      { q: 'Why do OldValue and NewValue contain backslashes and quotes?', a: 'Entra embeds serialized JSON strings inside JSON properties, requiring a second decode pass for nested diffing.' },
      { q: 'Which RecordType uses ModifiedProperties most heavily?', a: 'RecordType 8 (AzureActiveDirectory) uses ModifiedProperties across nearly all directory, role, app, and policy changes.' }
    ]
  },
  {
    slug: 'decoding-auditdata-appaccesscontext-oauth-ids',
    layoutVariant: 'hunting',
    seoTitle: 'Decoding AuditData AppAccessContext OAuth IDs',
    title: 'Decoding AuditData AppAccessContext & OAuth Application GUIDs',
    description: 'Interpret Purview AuditData AppAccessContext fields—ClientAppId, APIId, and CorrelationId—to spot rogue OAuth app abuse and token replay.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'AuditData AppAccessContext ClientAppId',
    mitreId: 'T1528',
    relatedRules: ['AV-005', 'AV-007'],
    readTime: '7 min read',
    published: '2026-12-15',
    updated: '2026-12-18',
    directAnswer: 'AppAccessContext inside Purview AuditData JSON records which OAuth client application accessed Exchange, SharePoint, or Microsoft Graph resources during an audited operation. Mapping ClientAppId, APIId, and UniqueTokenId ties file downloads and mailbox reads straight back to Entra enterprise applications and sign-in sessions—exposing illicit OAuth consent abuse.',
    intro: [
      'When attackers operate through a consented third-party OAuth app or stolen refresh token, UserId alone looks legitimate—and IP addresses may belong to cloud hosting ranges used by legitimate SaaS apps.',
      'AppAccessContext reveals the exact application GUID making the API call so defenders can quickly disable rogue enterprise apps or revoke grants.'
    ],
    deepDive: [
      'AppAccessContext typically surfaces ClientAppId (the calling OAuth application ID), APIId (the target resource API such as Exchange Online or Graph), CorrelationId, and UniqueTokenId (or TokenIssuedAtTime). Some workloads emit ClientAppId even when interactive user tokens are absent.',
      'Comparing ClientAppId against approved tenant Enterprise Applications immediately exposes rare, freshly consented, or first-party scripting clients (e.g., PowerShell/CLI utilities) touching sensitive mailboxes or SharePoint libraries.'
    ],
    scenario: [
      'Analysts see RecordType 50 MailItemsAccessed events occurring continuously at 03:00 UTC for sales-vp@contoso-demo.invalid from 192.0.2.133. Inspecting AppAccessContext.ClientAppId reveals an unapproved third-party app GUID consented three days prior, enabling instant app revocation.'
    ],
    fieldTable: [
      ['AppAccessContext.ClientAppId', 'OAuth application GUID calling the API', 'Unrecognized or newly consented app GUID'],
      ['AppAccessContext.APIId', 'Target resource API GUID accessed', 'Exchange, Graph, or SharePoint scope'],
      ['AppAccessContext.UniqueTokenId', 'Token instance identifier', 'Links multiple API calls to one token'],
      ['AppAccessContext.IssuedAtTime', 'Token issuance timestamp (UTC)', 'Checks whether token predates password reset'],
      ['AppAccessContext.CorrelationId', 'Request correlation GUID', 'Pivots into Entra request diagnostics'],
      ['ClientIPAddress', 'Network calling the workload API', 'Separates SaaS vendor IP from VPS replay']
    ],
    comparisonTitle: 'Authorized SaaS App vs. Rogue OAuth Collector',
    comparisonHeaders: ['Signal', 'Approved Integration', 'Rogue App Abuse'],
    comparisonRows: [
      ['ClientAppId', 'Cataloged IT-approved enterprise app', 'Unknown GUID or unexpected CLI client'],
      ['Access Timing', 'Steady historical baseline across users', 'Sudden burst on one targeted executive'],
      ['Token Lineage', 'Normal service principal rotation', 'Token IssuedAtTime precedes recent remediation']
    ],
    jsonTitle: 'Sample AppAccessContext Inside AuditData',
    jsonSample: '{\n  "Operation": "MailItemsAccessed",\n  "RecordType": 50,\n  "UserId": "sales-vp@contoso-demo.invalid",\n  "ClientIPAddress": "192.0.2.133",\n  "AppAccessContext": {\n    "ClientAppId": "77777777-1111-4000-8000-000000000032",\n    "APIId": "00000002-0000-0ff1-ce00-000000000000",\n    "UniqueTokenId": "tok-demo-32",\n    "IssuedAtTime": "2026-12-12T04:12:00Z"\n  }\n}',
    jsonWalkthrough: [
      'ClientAppId pinpoints the calling application, while IssuedAtTime proves whether the token was minted before or after a credential reset.'
    ],
    commandTitle: 'Group Workload Events by ClientAppId in KQL',
    commandSample: 'OfficeActivity\n| where isnotempty(AppAccessContext)\n| extend ClientAppId = tostring(todynamic(AppAccessContext).ClientAppId)\n| summarize Events = count(), Users = dcount(UserId) by ClientAppId, Operation\n| order by Users asc, Events desc',
    commandOutputTitle: 'Sample Rare OAuth Client Ranking',
    commandOutputSample: 'ClientAppId                          Operation          Events Users\n-----------                          ---------          ------ -----\n77777777-1111-4000-8000-000000000032 MailItemsAccessed  418    1',
    triageSteps: [
      'Flatten AppAccessContext.ClientAppId across Exchange and SharePoint telemetry.',
      'Resolve unfamiliar GUIDs against Entra Enterprise Applications and App Registrations.',
      'Inspect RecordType 8 for matching Consent to application or OAuth2PermissionGrant entries.',
      'Disable unauthorized service principals and revoke all delegated refresh tokens immediately.'
    ],
    verificationChecklist: [
      'Confirm malicious ClientAppId is disabled and its OAuth2PermissionGrants are deleted.',
      'Verify no new workload requests appear from the revoked UniqueTokenId.',
      'Confirm user consent settings restrict unverified third-party apps.'
    ],
    pitfalls: [
      'Many legitimate Microsoft first-party apps share well-known GUIDs; verify against Microsoft’s official app-ID documentation before blocking.',
      'Older or certain admin events may omit AppAccessContext entirely.'
    ],
    faqs: [
      { q: 'Does resetting a user’s password invalidate an active OAuth app grant?', a: 'Not necessarily; revoke delegated grants, disable the enterprise app, and invalidate user refresh tokens explicitly.' },
      { q: 'What is APIId 00000002-0000-0ff1-ce00-000000000000?', a: 'It identifies the Office 365 Exchange Online resource API targeted by the calling OAuth client.' },
      { q: 'How does AuditVane surface AppAccessContext?', a: 'AuditVane flattens ClientAppId and related sub-fields directly to searchable dotted columns and links suspect OAuth IDs with rule AV-005.' }
    ]
  },
  {
    slug: 'decoding-auditdata-deviceproperties-telemetry',
    layoutVariant: 'playbook',
    seoTitle: 'Decoding AuditData DeviceProperties Telemetry',
    title: 'Decoding AuditData DeviceProperties OS, Browser & Compliance Fields',
    description: 'Flatten Purview AuditData DeviceProperties arrays to identify unmanaged OS platforms, compliance flags, browser types, and spoofing cues.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'AuditData DeviceProperties parsing',
    mitreId: 'T1078',
    relatedRules: ['AV-003', 'AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-18',
    directAnswer: 'DeviceProperties is a {Name, Value} array inside Entra ID RecordType 15 AuditData records summarizing the client endpoint’s OS, BrowserType, Id, TrustType, and IsCompliant flags. Promoting these properties helps responders spot unmanaged Linux/headless devices signing into otherwise Windows/macOS corporate accounts—even when attackers spoof HTTP User-Agent strings.',
    intro: [
      'During Adversary-in-the-Middle or credential-replay intrusions, attackers often swap IPs cleanly yet neglect endpoint posture. DeviceProperties exposes device registration, compliance, and OS signals captured at token issuance.',
      'Just like ExtendedProperties, DeviceProperties arrives as an unordered array of Name/Value objects that must be mapped by key name.'
    ],
    deepDive: [
      'Standard keys include OS (e.g., Windows 10, MacOs, Linux, iOS), BrowserType (Chrome, Edge, Safari, Mobile Safari), SessionId, IsCompliant, IsCompliantAndManaged, TrustType (Workplace, AzureAd, Hybrid), and Id (Entra device GUID). Note that empty Id values confirm an unregistered or unmanaged endpoint.',
      'Keep in mind BrowserType and OS values derive partly from client headers and can be spoofed by attackers. Treat DeviceId, TrustType, and IsCompliant cryptographic device-claim indicators as far stronger proof of corporate ownership.'
    ],
    scenario: [
      'Comparing RecordType 15 logins for finance-vp@contoso-demo.invalid, analysts see standard weekday sessions from a compliant Hybrid-joined Windows device ID, followed at 22:14 UTC by a blank Device ID, IsCompliant "false", and OS "Linux" from 203.0.113.210.'
    ],
    fieldTable: [
      ['DeviceProperties.Id', 'Entra device GUID (blank if unregistered)', 'Blank ID on managed-only user persona'],
      ['DeviceProperties.OS', 'Reported client operating system', 'Sudden OS shift vs. corporate baseline'],
      ['DeviceProperties.BrowserType', 'Parsed browser family label', 'Unexpected browser or headless indicator'],
      ['DeviceProperties.IsCompliant', 'Intune/MDM compliance state', 'False or absent during active session'],
      ['DeviceProperties.TrustType', 'Join state (Hybrid, AzureAd, Workplace)', 'Missing trust state on corporate laptop user'],
      ['DeviceProperties.SessionId', 'Authentication session link GUID', 'Correlates device posture to later access']
    ],
    comparisonTitle: 'Corporate Endpoint vs. Unmanaged Replay Host',
    comparisonHeaders: ['Device Attribute', 'Managed Corporate Device', 'Suspicious Unmanaged Session'],
    comparisonRows: [
      ['Id & TrustType', 'Populated GUID + Hybrid/AzureAd join', 'Empty Id and no TrustType'],
      ['IsCompliant', 'True matching Intune policy', 'False or omitted'],
      ['OS Consistency', 'Matches assigned corporate laptop/phone', 'Unusual Linux or rare desktop OS']
    ],
    jsonTitle: 'Sample DeviceProperties Array in RecordType 15',
    jsonSample: '{\n  "Operation": "UserLoggedIn",\n  "RecordType": 15,\n  "UserId": "finance-vp@contoso-demo.invalid",\n  "ClientIP": "203.0.113.210",\n  "DeviceProperties": [\n    { "Name": "OS", "Value": "Linux" },\n    { "Name": "BrowserType", "Value": "Chrome" },\n    { "Name": "IsCompliant", "Value": "False" },\n    { "Name": "SessionId", "Value": "88888888-0000-4000-8000-000000000033" }\n  ]\n}',
    jsonWalkthrough: [
      'Notice the absence of Id and TrustType keys: together with IsCompliant "False", they prove Entra did not validate a managed corporate device certificate.'
    ],
    commandTitle: 'Promote DeviceProperties to Columns in PowerShell',
    commandSample: 'Import-Csv .\\rt15.csv |\n  ForEach-Object {\n    $d = $_.AuditData | ConvertFrom-Json\n    $dp = @{}\n    foreach ($item in $d.DeviceProperties) { $dp[$item.Name] = $item.Value }\n    [PSCustomObject]@{ Time=$d.CreationTime; User=$d.UserId; IP=$d.ClientIP; OS=$dp["OS"]; Compliant=$dp["IsCompliant"]; DeviceId=$dp["Id"] }\n  }',
    commandOutputTitle: 'Sample Device Posture Comparison',
    commandOutputSample: 'Time                 User                             IP             OS      Compliant DeviceId\n----                 ----                             --             --      --------- --------\n2026-12-15T22:14:09Z finance-vp@contoso-demo.invalid  203.0.113.210  Linux   False',
    triageSteps: [
      'Flatten DeviceProperties[] by Name across all RecordType 15 logins for the affected account.',
      'Build a 30-day baseline of known DeviceProperties.Id and TrustType values per user.',
      'Flag any successful login with empty DeviceId or unexpected OS/compliance transition.',
      'Join SessionId downstream to Exchange and SharePoint logs to verify what the unmanaged session touched.'
    ],
    verificationChecklist: [
      'Confirm Conditional Access policies evaluate device compliance or Hybrid join where required.',
      'Verify blank DeviceId sessions from suspect IPs are revoked and blocked.',
      'Confirm legitimate BYOD mobile users are documented to avoid recurring false positives.'
    ],
    pitfalls: [
      'OS and BrowserType derive from HTTP headers and can easily be forged; rely on Entra DeviceId, TrustType, and IsCompliant for stronger trust.',
      'Approved personal phones without Intune enrollment also appear with blank Id or IsCompliant=False.'
    ],
    faqs: [
      { q: 'Is DeviceProperties.Id populated for every laptop?', a: 'Only devices registered or joined in Entra ID carry a DeviceProperties.Id GUID; unmanaged browsers leave it blank or omitted.' },
      { q: 'Can attackers spoof IsCompliant=True?', a: 'No; compliance derives from verified Entra device certificate claims evaluated by Microsoft rather than plain HTTP headers.' },
      { q: 'Does DeviceProperties appear in RecordType 1 ExchangeAdmin logs?', a: 'No, DeviceProperties primarily populates Entra ID RecordType 15 STS logon records and native Entra SigninLogs.' }
    ]
  },
  {
    slug: 'decoding-auditdata-actor-target-arrays-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Decoding AuditData Actor & Target Arrays',
    title: 'Decoding AuditData Actor & Target Arrays in Entra Directory Logs',
    description: 'Reference guide to Purview AuditData Actor and Target arrays, numeric ID Type codes, UserId fallback traps, and service principal attribution.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'AuditData Actor Target arrays Entra',
    mitreId: 'T1098',
    relatedRules: ['AV-004', 'AV-005', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-19',
    directAnswer: 'RecordType 8 (AzureActiveDirectory) AuditData payloads represent acting and impacted entities inside Actor and Target arrays rather than single flat UserId strings. Each element pairs an ID with a numeric Type code distinguishing users, service principals, applications, groups, and GUIDs—essential for tracing non-human automation and privilege escalation accurately.',
    intro: [
      'Relying strictly on the top-level UserId column when reviewing Entra ID mutations leads to confusing attributions—sometimes displaying an opaque GUID, "Microsoft Substrate", or the initiating user instead of the affected executive.',
      'Decoding Actor[] and Target[] side-by-side clarifies exactly who performed the action and which directory object absorbed the change.'
    ],
    deepDive: [
      'Entra emits multiple Actor entries when both a service principal (app) and a delegated user participate, or emits only an app object ID for app-only Graph automation. Numeric Type codes label the format of ID—for instance, Type 0/1/2/3/5 typically separate GUIDs, names, PUIDs, SPNs, and UPNs across legacy Purview mappings.',
      'Similarly, Target[] often carries two or more items—one holding the human-readable UPN and another holding the immutable Object ID GUID—so keeping the full array intact protects cross-log joins even after a user is renamed.'
    ],
    scenario: [
      'An analyst investigates "Reset user password" in RecordType 8 where UserId reads a cryptic GUID. Unpacking Actor[] exposes an over-privileged provisioning app service principal, while Target[] names cfo@contoso-demo.invalid—pinpointing workload-identity abuse immediately.'
    ],
    fieldTable: [
      ['Actor[].ID', 'Identifier of user, app, or system actor', 'Unfamiliar service principal GUID'],
      ['Actor[].Type', 'Numeric format code for Actor ID', 'Distinguishes UPN vs. Object GUID vs. SPN'],
      ['Target[].ID', 'Identifier of modified Entra object', 'Privileged account, group, or policy GUID'],
      ['Target[].Type', 'Numeric format code for Target ID', 'Pair UPN entry with immutable GUID'],
      ['UserId', 'Flattened primary actor hint', 'May hide secondary delegated app context'],
      ['ObjectId', 'Single primary target fallback', 'Less complete than full Target[] array']
    ],
    comparisonTitle: 'Top-Level UserId vs. Full Actor / Target Arrays',
    comparisonHeaders: ['Scenario', 'Top-Level UserId Only', 'Actor[] + Target[] Insight'],
    comparisonRows: [
      ['Delegated App Edit', 'Shows only user UPN or GUID', 'Lists both acting user and calling app'],
      ['App-Only Graph Call', 'Displays opaque service principal ID', 'Shows app ID, SPN, and target object clearly'],
      ['User Rename / Delete', 'UPN changes break joins later', 'Immutable Target GUID stays joinable']
    ],
    jsonTitle: 'Sample Actor & Target Arrays in RecordType 8',
    jsonSample: '{\n  "Operation": "Reset user password",\n  "RecordType": 8,\n  "UserId": "99999999-0000-4000-8000-000000000034",\n  "Actor": [\n    { "ID": "99999999-0000-4000-8000-000000000034", "Type": 2 },\n    { "ID": "sp-provisioning@contoso-demo.invalid", "Type": 1 }\n  ],\n  "Target": [\n    { "ID": "cfo@contoso-demo.invalid", "Type": 5 },\n    { "ID": "aaaaaaaa-1111-4000-8000-000000000099", "Type": 2 }\n  ]\n}',
    jsonWalkthrough: [
      'Both arrays supply complementary formats: preserving the Target GUID lets teams join historical events even if the UPN changes post-incident.'
    ],
    commandTitle: 'Extract Readable Actor & Target Pairs in PowerShell',
    commandSample: 'Import-Csv .\\rt8.csv |\n  ForEach-Object {\n    $d = $_.AuditData | ConvertFrom-Json\n    $actors = ($d.Actor | ForEach-Object { "$($_.ID)($($_.Type))" }) -join "; "\n    $targets = ($d.Target | ForEach-Object { "$($_.ID)($($_.Type))" }) -join "; "\n    [PSCustomObject]@{ Time=$d.CreationTime; Op=$d.Operation; Actors=$actors; Targets=$targets }\n  }',
    commandOutputTitle: 'Sample Actor/Target Extraction',
    commandOutputSample: 'Time                 Op                  Actors                                          Targets\n----                 --                  ------                                          -------\n2026-12-16T09:12:30Z Reset user password 99999999...(2); sp-provisioning@contoso-demo... cfo@contoso-demo.invalid(5); aaaaaaaa...(2)',
    triageSteps: [
      'Always parse Actor[] and Target[] alongside UserId whenever investigating RecordType 8 mutations.',
      'Resolve unfamiliar GUIDs in Actor[] to Entra Enterprise Applications or Service Principals.',
      'Join Target GUIDs instead of mutable display names or UPNs across long-window investigations.',
      'Audit ModifiedProperties on the same row to verify exact attributes changed on Target.'
    ],
    verificationChecklist: [
      'Confirm parser concatenates all Actor and Target elements rather than taking only index 0.',
      'Verify service principal Actors match expected app ownership and permission scopes.',
      'Confirm deleted targets are checked in Entra Deleted Items / Recycle Bin when needed.'
    ],
    pitfalls: [
      'Reading only Target[0].ID drops either the UPN or the immutable GUID depending on array ordering.',
      'Native Graph AuditLogs use initiatedBy and targetResources instead of Actor/Target, so crosswalk schemas carefully when merging feeds.'
    ],
    faqs: [
      { q: 'Why do Actor and Target sometimes repeat the same entity?', a: 'Self-service actions like MFA registration or password change list the same user as both Actor and Target.' },
      { q: 'How does Purview Actor/Target map to Graph AuditLogs?', a: 'Actor maps roughly to initiatedBy (user or app), while Target maps to targetResources inside Graph directoryAudits.' },
      { q: 'Should SIEM rules alert on Actor GUIDs directly?', a: 'Enrich Actor GUIDs against an Entra service-principal lookup table so analysts immediately see friendly app names.' }
    ]
  },
  {
    slug: 'deduplicating-purview-ual-csv-exports-recordid',
    layoutVariant: 'walkthrough',
    seoTitle: 'Deduplicating Purview UAL Exports by RecordId',
    title: 'Deduplicating Microsoft Purview UAL CSV Exports Using RecordId',
    description: 'Eliminate duplicate rows from overlapping Search-UnifiedAuditLog time slices and API polls using RecordId / AuditData.Id safely.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'deduplicate Purview UAL RecordId',
    mitreId: 'T1530',
    relatedRules: ['AV-007', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'Overlapping time slices, ReturnLargeSet retries, and multi-page Management Activity API polls routinely introduce duplicate events into Microsoft Purview exports. Deduplicating strictly on the GUID key RecordId (CSV top-level) or AuditData.Id (JSON payload) preserves unique actions while keeping identical timestamps and legitimately repeated operations intact.',
    intro: [
      'When responders stitch together hourly CSV chunks with small overlap windows to guarantee zero missed records, duplicate rows quickly inflate download counts, skewed KPIs, and legal breach estimates.',
      'Conversely, deduplicating naively by CreationTime + Operation + UserId accidentally destroys real rapid-fire attacker actions occurring within the same second.'
    ],
    deepDive: [
      'Every event written into Purview receives a globally unique GUID exposed as RecordId in CSV exports and Id inside AuditData JSON (and Management Activity API blobs). Deduplicating on that identifier is both safe and deterministic across overlapping time slices and multi-collector streams.',
      'Watch out for UTF-8 BOM prefixes corrupting the column name RecordId into \\uFEFFRecordId, or whitespace padding introduced during Excel re-saves—both cause silent deduplication failures.'
    ],
    scenario: [
      'Merging six overlapping 4-hour slices for eng@contoso-demo.invalid yields 1,420 raw CSV lines and triggers an exaggerated exfiltration count. Deduplicating on normalized RecordId trims 285 exact overlap copies, leaving 1,135 verified unique events.'
    ],
    fieldTable: [
      ['RecordId', 'Top-level CSV column holding event GUID', 'Primary safe deduplication key'],
      ['AuditData.Id', 'JSON GUID mirroring RecordId', 'Use when merging API JSON + CSV exports'],
      ['CreationTime', 'Event UTC timestamp (not unique)', 'Never use alone as dedup key'],
      ['Row count delta', 'Raw vs. deduplicated line totals', 'Validates overlap cleanup cleanly'],
      ['BOM-prefixed header', '\\uFEFFRecordId corruption artifact', 'Strip BOM before accessing RecordId'],
      ['Case / whitespace', 'GUID casing or accidental spaces', 'Trim and lowercase before hashing']
    ],
    comparisonTitle: 'Safe vs. Unsafe Deduplication Keys',
    comparisonHeaders: ['Dedup Key', 'Correctness', 'DFIR Risk'],
    comparisonRows: [
      ['RecordId / AuditData.Id', 'Deterministic unique event GUID', 'Safe — keeps genuine same-second bursts'],
      ['Time + Operation + User', 'Collapses distinct rapid actions', 'Drops real bulk downloads or deletions'],
      ['Full Raw Line Text', 'Fails across JSON formatting differences', 'Misses duplicates from API vs. CSV merges']
    ],
    jsonTitle: 'Cross-Source GUID Parity Example',
    jsonSample: '{\n  "CsvColumn_RecordId": "aaaaaaaa-2222-4000-8000-000000000035",\n  "AuditData_Id": "aaaaaaaa-2222-4000-8000-000000000035",\n  "SourceA": "Search-UnifiedAuditLog slice 1",\n  "SourceB": "Search-UnifiedAuditLog slice 2"\n}',
    jsonWalkthrough: [
      'Because RecordId matches AuditData.Id verbatim, teams can even deduplicate blended datasets exported from both PowerShell CSV and Management Activity API blobs.'
    ],
    commandTitle: 'Deduplicate Overlapping Purview CSVs in PowerShell',
    commandSample: '$seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)\nGet-ChildItem .\\slice_*.csv | ForEach-Object {\n  Import-Csv $_.FullName | Where-Object { $seen.Add(($_.RecordId).Trim()) }\n} | Export-Csv .\\ual_dedup.csv -NoTypeInformation -Encoding utf8NoBOM',
    commandOutputTitle: 'Sample Deduplication Verification Log',
    commandOutputSample: 'Raw rows across 6 slices: 1420 | Unique RecordId rows written: 1135 | Duplicates removed: 285',
    triageSteps: [
      'Strip any leading UTF-8 BOM before reading the RecordId column header.',
      'Trim whitespace and lowercase RecordId (falling back to AuditData.Id if CSV column naming differs).',
      'Use a HashSet (or Python set) to retain the first seen copy while logging raw vs. deduplicated counts.',
      'Retain original raw slices read-only with SHA-256 hashes for forensic chain of custody.'
    ],
    verificationChecklist: [
      'Confirm raw count minus duplicate count equals output row count.',
      'Verify identical same-second bursts with distinct RecordIds survived deduplication.',
      'Confirm original overlapping raw CSV files remain untouched as preserved evidence.'
    ],
    pitfalls: [
      'Opening a Purview CSV in Excel and saving alters timestamp strings and quote escaping, though RecordId usually remains intact—avoid Excel for preprocessing.',
      'If a script mixes Identity and RecordId column names from different PowerShell cmdlet wrappers, normalize column aliases before hashing.'
    ],
    faqs: [
      { q: 'Can two genuinely distinct events share the same RecordId?', a: 'RecordId is generated as a GUID per audit event, so collisions are astronomically unlikely; duplicates arise from overlapping queries or retries.' },
      { q: 'Should I overlap Search-UnifiedAuditLog slices on purpose?', a: 'Yes—a 5- to 15-minute overlap protects against clock or boundary quirks, as long as you deduplicate on RecordId afterward.' },
      { q: 'Does RecordId exist on Management Activity API blobs?', a: 'Yes, it appears inside each JSON object under the key Id.' }
    ]
  },
  {
    slug: 'fixing-utf8-bom-encoding-purview-ual-csv-exports',
    layoutVariant: 'hunting',
    seoTitle: 'Fixing UTF-8 BOM Issues in Purview UAL CSVs',
    title: 'Fixing UTF-8 BOM & Encoding Issues in Purview UAL CSV Exports',
    description: 'Troubleshoot UTF-8 BOM (EF BB BF), mojibake subjects, and PowerShell 5.1 vs 7 encoding quirks breaking Purview Unified Audit Log parsers.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'UTF-8 BOM Purview UAL CSV encoding',
    mitreId: 'T1530',
    relatedRules: ['AV-001', 'AV-007'],
    readTime: '6 min read',
    published: '2026-12-17',
    updated: '2026-12-20',
    directAnswer: 'Windows PowerShell 5.1 writes a three-byte UTF-8 Byte Order Mark (EF BB BF) when exporting Purview CSVs with -Encoding UTF8, silently renaming the first header to \\uFEFFRecordId. That breaks strict Python, Node.js, and SIEM parsers—causing KeyError failures or dropped IDs unless read with utf-8-sig or stripped safely before parsing.',
    intro: [
      'A classic incident-response snag strikes right when merging logs across Windows jump boxes and Linux analysis hosts: a script reports "RecordId column not found" even though RecordId is visibly sitting in column A.',
      'Understanding UTF-8 BOM bytes and legacy Windows-1252 mojibake keeps automated timelines running reliably under pressure.'
    ],
    deepDive: [
      'Windows PowerShell 5.1’s Export-Csv defaults to ASCII unless told otherwise (corrupting international filenames and email subjects into ?), and its -Encoding UTF8 always prepends EF BB BF. PowerShell 7 switches default CSV encoding to UTF-8 without BOM.',
      'Reading files in Python using encoding="utf-8-sig" automatically consumes an optional BOM while reading standard BOM-less UTF-8 cleanly. In JavaScript/browser workers, strip leading \\uFEFF from decoded text before parsing RFC 4180 headers.'
    ],
    scenario: [
      'An analyst exports Purview logs for a global team on Windows PowerShell 5.1 using default Export-Csv, then feeds the file into a Python flattener—losing accented German SharePoint filenames and throwing KeyError on RecordId. Re-exporting with UTF-8 and opening via utf-8-sig resolves both errors.'
    ],
    fieldTable: [
      ['0xEF 0xBB 0xBF (BOM)', 'Leading UTF-8 Byte Order Mark bytes', 'Corrupts column 1 header name if unstripped'],
      ['\\uFEFFRecordId', 'Resulting broken dictionary key', 'Breaks dedup lookups silently'],
      ['? replacement chars', 'ASCII export data loss on Unicode', 'Destroys non-ASCII filenames/subjects'],
      ['Mojibake (Ã©, â€™)', 'UTF-8 misread as Windows-1252/Latin-1', 'Prevents accurate keyword search hits'],
      ['utf-8-sig (Python)', 'BOM-tolerant UTF-8 decoder', 'Handles both PS 5.1 and PS 7 files'],
      ['CRLF vs LF', 'Windows vs Unix line endings', 'Safe in RFC 4180 parsers, check embedded newlines']
    ],
    comparisonTitle: 'PowerShell Export Encoding Behavior',
    comparisonHeaders: ['Shell & Flag', 'BOM Written?', 'Non-ASCII Filenames Safe?'],
    comparisonRows: [
      ['PS 5.1 Export-Csv (Default)', 'No (ASCII)', 'No — corrupts Unicode to ?'],
      ['PS 5.1 Export-Csv -Encoding UTF8', 'Yes (EF BB BF)', 'Yes — strip BOM in downstream tools'],
      ['PS 7 Export-Csv (Default / utf8NoBOM)', 'No', 'Yes — best cross-platform standard']
    ],
    jsonTitle: 'Header Byte Comparison (BOM vs Clean UTF-8)',
    jsonSample: '{\n  "file_ps51_utf8_hex": "EF BB BF 52 65 63 6F 72 64 49 64",\n  "decoded_naive_utf8": "\\uFEFFRecordId",\n  "decoded_utf8_sig": "RecordId",\n  "file_ps7_utf8NoBOM_hex": "52 65 63 6F 72 64 49 64"\n}',
    jsonWalkthrough: [
      'Those first three hex bytes (EF BB BF) are invisible in many editors yet break strict header matching on column 1.'
    ],
    commandTitle: 'Inspect First Bytes & Parse Safely in Python',
    commandSample: 'import csv\nwith open("ual_export.csv", "rb") as f:\n    print("Leading bytes:", f.read(4).hex())\nwith open("ual_export.csv", "r", encoding="utf-8-sig", newline="") as f:\n    reader = csv.DictReader(f)\n    print("Headers:", reader.fieldnames)',
    commandOutputTitle: 'Sample Diagnostic Output',
    commandOutputSample: 'Leading bytes: efbbbf52\nHeaders: [\'RecordId\', \'CreationDate\', \'RecordType\', \'Operations\', \'UserIds\', \'AuditData\']',
    triageSteps: [
      'Always pass -Encoding UTF8 in Windows PowerShell 5.1 (never default ASCII) or run PowerShell 7 utf8NoBOM.',
      'Configure Python CSV loaders with encoding="utf-8-sig" and JS/Node parsers to strip leading \\uFEFF.',
      'Pass newline="" in Python csv.DictReader so embedded multiline JSON fields parse correctly.',
      'Inspect international filenames and email subjects after load to verify zero ? or mojibake corruption.'
    ],
    verificationChecklist: [
      'Confirm header index 0 equals exact "RecordId" with length 8 characters.',
      'Verify non-ASCII SharePoint filenames render cleanly after CSV import.',
      'Confirm original raw export hashes are preserved before re-encoding working copies.'
    ],
    pitfalls: [
      'Excel requires UTF-8 BOM to auto-detect Unicode properly when double-clicking CSVs, whereas Linux CLI tools prefer no BOM—keep raw archives BOM-less and only add BOM for dedicated Excel copies if needed.',
      'Never overwrite original evidence collected in ASCII; re-run the Purview export in UTF-8 instead.'
    ],
    faqs: [
      { q: 'Does AuditVane handle UTF-8 BOM CSVs automatically?', a: 'Yes, AuditVane strips leading UTF-8 BOM characters during client-side file decoding before parsing headers.' },
      { q: 'Why did my filenames turn into question marks?', a: 'Windows PowerShell 5.1 Export-Csv defaults to ASCII when -Encoding is omitted, irreversibly replacing non-ASCII characters with ?.' },
      { q: 'Is utf-8-sig safe on files that do NOT have a BOM?', a: 'Yes; Python’s utf-8-sig codec consumes the BOM if present and behaves identically to standard utf-8 if absent.' }
    ]
  },
  {
    slug: 'preventing-excel-formula-injection-ual-csv-export',
    layoutVariant: 'playbook',
    seoTitle: 'Prevent Excel Formula Injection in UAL CSVs',
    title: 'Preventing Excel Formula Injection in Purview UAL CSV Exports',
    description: 'Neutralize CSV formula injection (CWE-1236) when exporting attacker-controlled inbox rule names, subjects, and filenames from Purview UAL logs.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'CSV formula injection Purview UAL Excel',
    mitreId: 'T1059',
    relatedRules: ['AV-001', 'AV-008'],
    readTime: '6 min read',
    published: '2026-12-18',
    updated: '2026-12-20',
    directAnswer: 'Microsoft Purview CSV exports contain untrusted attacker-controlled strings—such as inbox rule names, email subjects, User-Agents, and SharePoint filenames. If any value starts with =, +, -, @, tab, or carriage return and is opened directly in Excel, it may execute as a spreadsheet formula. Prefixing hazardous cells with a single quote neutralizes execution during analyst review.',
    intro: [
      'Incident responders routinely hand flattened Purview timelines in CSV format to legal counsel, HR, or executives who double-click them straight into Microsoft Excel.',
      'Because threat actors control subject lines, rule names, and filenames, unescaped audit exports create a direct spreadsheet-execution risk on analyst workstations.'
    ],
    deepDive: [
      'CSV formula injection (CWE-1236) triggers whenever spreadsheet software interprets leading characters =, +, -, or @ (even after leading tabs or carriage returns) as executable formulas or external references. Neutralizing requires prefixing a leading apostrophe (\') before RFC 4180 quoting so Excel displays the literal text harmlessly.',
      'Crucially, keep raw forensic CSV exports untouched for machine parsing and SHA-256 chain of custody. Apply formula neutralization specifically on flattened derivative spreadsheets destined for human review.'
    ],
    scenario: [
      'During BEC triage, an attacker creates an inbox rule named with a leading formula marker alongside an email subject crafted to trigger Excel evaluation. Flattening the CSV inside a neutralizing exporter prepends a single quote so legal teams review exact text safely with zero formula prompts.'
    ],
    fieldTable: [
      ['Leading =, +, -, @', 'Spreadsheet formula trigger prefixes', 'Most common untrusted injection vectors'],
      ['Leading \\t or \\r', 'Control whitespace bypass prefixes', 'Can precede formula triggers in parsers'],
      ['Inbox rule Name', 'Attacker-chosen string in Parameters', 'Frequently overlooked untrusted cell'],
      ['Email Subject', 'External sender-controlled header', 'Arrives verbatim inside AuditData JSON'],
      ['SourceFileName', 'Uploaded or shared file title', 'Untrusted string in RecordType 6 and 14'],
      ['UserAgent', 'HTTP header set directly by client', 'Arbitrary attacker-controlled text']
    ],
    comparisonTitle: 'Raw Evidence Copy vs. Excel-Safe Review Copy',
    comparisonHeaders: ['Artifact', 'Formula Handling', 'Intended Audience'],
    comparisonRows: [
      ['Raw Purview CSV Export', 'Unmodified original bytes + SHA-256 hash', 'Machine scripts, SIEM, legal archive'],
      ['Flattened Review CSV', 'Leading trigger chars prefixed with apostrophe', 'Excel review by SOC, legal, execs'],
      ['Direct Unescaped Flatten', 'Unsafe — leaves triggers active', 'Avoid handing to spreadsheet users']
    ],
    jsonTitle: 'Example Untrusted String Before & After Neutralization',
    jsonSample: '{\n  "field": "AuditData.Parameters.Name",\n  "raw_value": "=HYPERLINK(\\"https://example.invalid\\",\\"Verify\\")",\n  "excel_safe_value": "\'=HYPERLINK(\\"https://example.invalid\\",\\"Verify\\")"\n}',
    jsonWalkthrough: [
      'Adding a single leading apostrophe tells Excel to treat the cell strictly as literal text while keeping the underlying indicator readable to analysts.'
    ],
    commandTitle: 'Neutralize Formula Prefixes in Python CSV Export',
    commandSample: 'def neutralize_cell(val: str) -> str:\n    s = "" if val is None else str(val)\n    if s.startswith(("=", "+", "-", "@", "\\t", "\\r")):\n        return "\'" + s\n    return s\n\n# Apply only when writing human-review Excel CSV copies',
    commandOutputTitle: 'Sample Safe Output Behavior',
    commandOutputSample: 'Raw:       =HYPERLINK("https://example.invalid","Verify")\nExcelSafe: \'=HYPERLINK("https://example.invalid","Verify")',
    triageSteps: [
      'Preserve the unmodified raw Purview export in read-only evidence storage with a SHA-256 hash.',
      'Flatten AuditData using a tool or script that neutralizes leading formula prefixes automatically.',
      'Check untrusted columns (Subject, Name, SourceFileName, UserAgent, ExceptionInfo) specifically before distribution.',
      'Warn downstream reviewers never to click "Enable Content" or external links inside incident spreadsheets.'
    ],
    verificationChecklist: [
      'Confirm exported review CSVs neutralize leading =, +, -, @, tab, and CR characters.',
      'Verify negative numeric counts or IP values remain clearly readable for analysts.',
      'Confirm raw machine-parseable archives remain unmodified.'
    ],
    pitfalls: [
      'Neutralizing raw evidence before feeding scripts breaks exact string matching on negative numbers or hashes; neutralize only review exports.',
      'Some CSV viewers ignore single-quote prefixes unless configured for Excel semantics—always test in the target spreadsheet app.'
    ],
    faqs: [
      { q: 'Does AuditVane neutralize CSV formula injection on export?', a: 'Yes, AuditVane’s Flattened CSV exporter prefixes risky leading formula characters before download so Excel opens reports safely.' },
      { q: 'Should analysts neutralize +1 phone numbers too?', a: 'Yes, leading + triggers formula mode in spreadsheets; prefixing with an apostrophe keeps the visible number intact.' },
      { q: 'Does opening a raw Purview CSV inside VS Code execute formulas?', a: 'No, plain-text editors and client-side JSON viewers do not evaluate spreadsheet formulas.' }
    ]
  },
  {
    slug: 'powershell-7-vs-51-purview-ual-export-guide',
    layoutVariant: 'reference',
    seoTitle: 'PowerShell 7 vs 5.1 for Purview UAL Exports',
    title: 'PowerShell 7 vs 5.1 Differences for Purview UAL Export Scripts',
    description: 'Compare PowerShell 7 and Windows PowerShell 5.1 when running Search-UnifiedAuditLog exports, covering encoding, JSON depth, speed, and modules.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'PowerShell 7 vs 5.1 Search-UnifiedAuditLog',
    mitreId: 'T1530',
    relatedRules: ['AV-001', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-18',
    updated: '2026-12-20',
    directAnswer: 'PowerShell 7 outperforms Windows PowerShell 5.1 for Microsoft Purview UAL exports thanks to BOM-less UTF-8 defaults, faster ConvertFrom-Json handling, ForEach-Object -Parallel time-slice downloads, and improved cross-platform TLS support. Teams running legacy 5.1 scripts must explicitly set -Encoding UTF8, mind JSON depth limits, and avoid ASCII corruption.',
    intro: [
      'A script tested smoothly on an analyst’s macOS or Windows PowerShell 7 terminal frequently breaks on a hardened jump box still running Windows PowerShell 5.1—causing garbled filenames, broken headers, or truncated nested JSON.',
      'Knowing the exact behavioral differences prevents wasted debugging during urgent incident response collections.'
    ],
    deepDive: [
      'Key divergence centers on four areas: Export-Csv default encoding (ASCII in 5.1 vs. utf8NoBOM in 7), ConvertFrom-Json/ConvertTo-Json performance and default depth limits (ConvertTo-Json defaults to depth 2 in both, truncating nested AuditData objects to type strings unless -Depth 20 is passed), parallel loop support, and ExchangeOnlineManagement authentication flows.',
      'Additionally, Windows PowerShell 5.1 relies on .NET Framework TLS defaults and older WebRequest behaviors, while PowerShell 7 runs on modern .NET with cleaner HTTP handling and Linux/macOS portability.'
    ],
    scenario: [
      'An IR team runs an inherited collection script on a jump box using PowerShell 5.1 without -Encoding UTF8 or -Depth 20. Resulting JSON exports collapse Parameters arrays into "System.Object[]" strings until re-run properly in PowerShell 7 with explicit -Depth 20.'
    ],
    fieldTable: [
      ['Export-Csv default', 'ASCII (5.1) vs. utf8NoBOM (7)', '5.1 drops Unicode unless overridden'],
      ['-Encoding UTF8', 'BOM in 5.1 vs. no BOM in 7', 'Breaks naive header matching from 5.1'],
      ['ConvertTo-Json -Depth', 'Defaults to 2 in both versions', 'Omitting truncates nested arrays silently'],
      ['ConvertFrom-Json -AsHashtable', 'Available only in PowerShell 7+', 'Handles duplicate-case JSON keys safely'],
      ['ForEach-Object -Parallel', 'PowerShell 7+ only', 'Speeds independent user/slice queries'],
      ['Cross-platform runtime', 'Windows only (5.1) vs. Win/Linux/macOS (7)', 'PS 7 aligns container and workstation tooling']
    ],
    comparisonTitle: 'PowerShell 5.1 vs. PowerShell 7 Export Matrix',
    comparisonHeaders: ['Capability', 'Windows PowerShell 5.1', 'PowerShell 7+'],
    comparisonRows: [
      ['Default CSV Encoding', 'ASCII (unsafe for Unicode)', 'UTF-8 without BOM (safe)'],
      ['JSON Key Casing', 'Throws on duplicate case-insensitive keys', '-AsHashtable avoids collisions'],
      ['Parallel Slicing', 'Requires Runspaces or Jobs', 'Built-in -Parallel (mind throttling)']
    ],
    jsonTitle: 'Depth Truncation Bug vs. Safe ConvertTo-Json',
    jsonSample: '{\n  "depth_2_broken": {\n    "Parameters": "System.Object[] System.Object[]"\n  },\n  "depth_20_intact": {\n    "Parameters": [{ "Name": "MoveToFolder", "Value": "RSS Feeds" }]\n  }\n}',
    jsonWalkthrough: [
      'Forgetting -Depth 20 during JSON serialization silently destroys nested Parameters, ModifiedProperties, and Folders arrays—leaving unrecoverable type names.'
    ],
    commandTitle: 'Check Runtime Version & Export Safely',
    commandSample: '$PSVersionTable.PSVersion\n$enc = if ($PSVersionTable.PSVersion.Major -ge 7) { "utf8NoBOM" } else { "UTF8" }\n$rows | ConvertTo-Json -Depth 20 | Set-Content -Path .\\ual.json -Encoding $enc\n$rows | Export-Csv -Path .\\ual.csv -NoTypeInformation -Encoding $enc',
    commandOutputTitle: 'Sample Version Check Output',
    commandOutputSample: 'Major Minor Patch\n----- ----- -----\n7     4     6',
    triageSteps: [
      'Check $PSVersionTable.PSVersion at the start of every IR collection script.',
      'Pass -Depth 20 (or higher) whenever saving AuditData objects with ConvertTo-Json.',
      'Force explicit UTF-8 encoding matching the detected PowerShell major version.',
      'Prefer PowerShell 7 with ExchangeOnlineManagement v3+ REST cmdlets over legacy remoting.'
    ],
    verificationChecklist: [
      'Verify exported JSON contains nested arrays rather than "System.Object[]" placeholders.',
      'Confirm non-ASCII filenames survive CSV export cleanly.',
      'Verify parallel slice concurrency stays below Exchange Online throttling thresholds.'
    ],
    pitfalls: [
      'ConvertFrom-Json in PowerShell 5.1 errors out when JSON contains keys differing only in letter case.',
      'Excessive -Parallel concurrency against Search-UnifiedAuditLog triggers HTTP 429 throttling and incomplete slices.'
    ],
    faqs: [
      { q: 'Does ExchangeOnlineManagement work on PowerShell 7?', a: 'Yes, ExchangeOnlineManagement v3+ supports PowerShell 7 across Windows, macOS, and Linux using REST-based cmdlets.' },
      { q: 'Why did my JSON export shrink suddenly?', a: 'ConvertTo-Json defaults to -Depth 2, collapsing deeper nested objects into type strings unless a larger -Depth value is specified.' },
      { q: 'Should I uninstall Windows PowerShell 5.1?', a: 'No; Windows ships 5.1 for OS compatibility. Install PowerShell 7 side-by-side and invoke pwsh for DFIR scripts.' }
    ]
  },
  {
    slug: 'multi-geo-m365-unified-audit-log-collection',
    layoutVariant: 'walkthrough',
    seoTitle: 'Multi-Geo M365 Unified Audit Log Collection',
    title: 'Multi-Geo Microsoft 365 Unified Audit Log Collection & Residency',
    description: 'Plan Purview Unified Audit Log collection across Microsoft 365 Multi-Geo tenants, handling satellite data residency, latency, and Graph scopes.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Multi-Geo M365 unified audit log collection',
    mitreId: 'T1530',
    relatedRules: ['AV-007', 'AV-010'],
    readTime: '7 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'In Microsoft 365 Multi-Geo tenants, mailbox and OneDrive/SharePoint content resides inside regional satellite geos while Unified Audit Logs remain queryable centrally through Purview, Search-UnifiedAuditLog, and the Management Activity API. However, responders must account for cross-region URL domains, privacy export laws, eDiscovery satellite routing, and slightly elevated ingestion latency.',
    intro: [
      'Global enterprises split data across North America, EU, APAC, and regional satellites to meet sovereignty mandates. During cross-border incidents, investigators frequently wonder whether a single central query misses satellite users.',
      'Knowing which audit telemetry aggregates centrally—and which recovery or eDiscovery actions stay geo-scoped—ensures complete evidence collection without violating regional privacy rules.'
    ],
    deepDive: [
      'Unified Audit Log records emit metadata centrally into the tenant’s Purview audit store regardless of a user’s PreferredDataLocation (PDL). Still, SharePoint SiteUrl hosts carry regional prefixes (e.g., contoso-eu.sharepoint.com), and Exchange/SharePoint content retrieval (Recoverable Items, eDiscovery exports) must target each user’s hosting geo.',
      'Cross-border DFIR teams should enforce client-side local parsing where regulatory mandates prohibit uploading regional employee logs to third-party web tools outside the approved jurisdiction.'
    ],
    scenario: [
      'Following a phish targeting users in both US and EU satellites, analysts run one central Search-UnifiedAuditLog query covering finance-eu@contoso-demo.invalid and confirm EU OneDrive SiteUrls appear alongside US records—then execute content preservation in each respective geo with zero cross-border cloud uploads.'
    ],
    fieldTable: [
      ['PreferredDataLocation (PDL)', 'User’s assigned M365 satellite geo code', 'Identifies where actual content resides'],
      ['SiteUrl regional host', 'Geo-specific SharePoint/OneDrive FQDN', 'Do not filter strictly on central host'],
      ['OrganizationId', 'Single shared tenant GUID across geos', 'Unified correlation boundary'],
      ['CreationTime (UTC)', 'Cross-region common clock basis', 'Never compare regional local clocks'],
      ['Content residency rule', 'Sovereign restriction on export storage', 'Keep local analysis within approved region'],
      ['Ingestion latency variance', 'Regional pipeline delay difference', 'Allow wider lookback buffer on satellites']
    ],
    comparisonTitle: 'Central vs. Geo-Scoped Operations in Multi-Geo',
    comparisonHeaders: ['Action', 'Scope', 'Analyst Guidance'],
    comparisonRows: [
      ['Purview UAL / API Queries', 'Central tenant aggregation', 'One query surfaces metadata across geos'],
      ['SharePoint URL Filtering', 'Regional host prefixes vary', 'Use wildcard/suffix matching across all hosts'],
      ['eDiscovery Content Export', 'Geo-aware content locations', 'Route exports per residency rules']
    ],
    jsonTitle: 'Sample Multi-Geo Satellite OneDrive AuditData Entry',
    jsonSample: '{\n  "CreationTime": "2026-12-19T08:40:15Z",\n  "RecordType": 6,\n  "Operation": "FileDownloaded",\n  "Workload": "OneDrive",\n  "UserId": "finance-eu@contoso-demo.invalid",\n  "ClientIP": "198.51.100.222",\n  "SiteUrl": "https://contoso-eur-my.sharepoint.invalid/personal/finance-eu/",\n  "SourceFileName": "EU-Payroll.xlsx"\n}',
    jsonWalkthrough: [
      'Notice the regional satellite domain prefix in SiteUrl; hardcoded filters matching only the central SharePoint FQDN silently miss EU and APAC downloads.'
    ],
    commandTitle: 'Check Multi-Geo Distribution & Wildcard SiteUrls in KQL',
    commandSample: 'OfficeActivity\n| where OfficeWorkload in ("SharePoint","OneDrive")\n| extend SiteHost = tostring(parse_url(SiteUrl).Host)\n| summarize Events = count(), Users = dcount(UserId) by SiteHost\n| sort by Events desc',
    commandOutputTitle: 'Sample Multi-Geo Host Inventory',
    commandOutputSample: 'SiteHost                               Events Users\n--------                               ------ -----\ncontoso.sharepoint.invalid             14200  620\ncontoso-eur-my.sharepoint.invalid      3890   185',
    triageSteps: [
      'Enumerate all active SharePoint and OneDrive regional hostnames rather than assuming one central URL.',
      'Query Purview UAL centrally using strict UTC timestamps while checking user PreferredDataLocation attributes.',
      'Verify SIEM ingestion latency separately for regional satellite events during live incidents.',
      'Process exported CSV/JSON files locally within jurisdiction using zero-upload browser or offline scripts.'
    ],
    verificationChecklist: [
      'Confirm URL-matching detections cover every satellite SharePoint/OneDrive domain.',
      'Verify legal counsel approves where exported evidence files and SIEM copies reside.',
      'Confirm timestamp sorting relies purely on UTC rather than regional user time zones.'
    ],
    pitfalls: [
      'Filtering detections with SiteUrl startswith "https://contoso.sharepoint.com" drops every satellite geo site.',
      'Assuming metadata aggregation implies content exports can cross jurisdictions freely risks compliance violations.'
    ],
    faqs: [
      { q: 'Do I need separate Search-UnifiedAuditLog connections per geo?', a: 'Generally no; Purview Unified Audit Logs aggregate centrally across satellites, though actual content retrieval and eDiscovery follow geo locations.' },
      { q: 'Why do EU and US timestamps look out of order in spreadsheets?', a: 'Exporting without strict UTC conversion applies workstation local time; always sort on AuditData.CreationTime in UTC.' },
      { q: 'Is zero-upload browser analysis helpful for GDPR?', a: 'Yes, inspecting logs locally in browser memory prevents copying EU employee identifiers onto external third-party servers.' }
    ]
  },
  {
    slug: 'purview-audit-log-ingestion-latency-and-gaps',
    layoutVariant: 'hunting',
    seoTitle: 'Purview Audit Log Ingestion Latency & Gaps',
    title: 'Purview Audit Log Ingestion Latency, Delays & Gap Detection',
    description: 'Measure Microsoft Purview Unified Audit Log ingestion lag, distinguish delivery delays from tampering, and re-poll recent IR windows safely.',
    pillar: 'purview-ual',
    pillarLabel: 'Purview UAL & Parsing',
    primaryKeyword: 'Purview audit log ingestion latency gaps',
    mitreId: 'T1562',
    relatedRules: ['AV-012'],
    readTime: '7 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'Microsoft Purview Unified Audit Logs are not instant: standard workloads routinely experience 30- to 90-minute ingestion latency, and some services can lag up to 24 hours under cloud backpressure. Investigators must avoid declaring a recent window clean after one early pull—always re-query later and monitor delta lag against active tampering controls.',
    intro: [
      'One of the costliest mistakes during live containment is exporting the last two hours of Purview logs immediately after spotting an alert and concluding "no inbox rule or download occurred."',
      'Because Exchange, SharePoint, and Entra pipelines publish asynchronously into Purview search indexes, recent events simply may not have arrived yet.'
    ],
    deepDive: [
      'Differentiate ingestion lag (difference between CreationTime and SIEM TimeGenerated or API blob contentCreated) from deliberate audit disabling. Tampering emits Set-AdminAuditLogConfig (RecordType 1) or halts events across all workloads abruptly, whereas normal latency affects select workloads transiently and later backfills chronologically.',
      'During active incidents, schedule follow-up re-queries at +2 hours and +24 hours covering the same containment boundary, deduplicating overlaps on RecordId.'
    ],
    scenario: [
      'Two hours after a phishing click by ops@contoso-demo.invalid, an initial Search-UnifiedAuditLog run shows zero MailItemsAccessed records. Re-polling the identical UTC window 18 hours later surfaces 11 delayed RecordType 50 events—proving early-window assumptions can mask real exposure.'
    ],
    fieldTable: [
      ['CreationTime', 'Actual UTC time event occurred', 'Anchor for chronological timelines'],
      ['TimeGenerated / contentCreated', 'When SIEM or API received blob', 'Subtract CreationTime to measure lag'],
      ['Lag p50 / p95', 'Median and tail delay per workload', 'Sudden multi-hour jump signals backpressure'],
      ['Zero-event interval', 'Extended window with no rows', 'Compare across workloads to rule out outage'],
      ['Set-AdminAuditLogConfig', 'Audit configuration mutation cmdlet', 'Checks for deliberate disabling (AV-012)'],
      ['Re-poll overlap', 'Delayed backfill check window', 'Deduplicate afterward via RecordId']
    ],
    comparisonTitle: 'Normal Ingestion Lag vs. Potential Audit Tampering',
    comparisonHeaders: ['Indicator', 'Normal Service Lag', 'Potential Tampering / Outage'],
    comparisonRows: [
      ['Event Shape', 'Gradual arrival later fills older minutes', 'Hard cliff with no backfill after 24h'],
      ['Config Cmdlets', 'No audit-config edits recorded', 'Set-AdminAuditLogConfig or mailbox bypass'],
      ['Service Health', 'Matches Microsoft 365 Service Health advisories', 'No advisory; only tenant or collector impacted']
    ],
    jsonTitle: 'Sample Latency Calculation Record',
    jsonSample: '{\n  "Id": "bbbbbbbb-0000-4000-8000-000000000040",\n  "Workload": "Exchange",\n  "Operation": "MailItemsAccessed",\n  "CreationTime": "2026-12-19T10:00:00Z",\n  "BlobContentCreated": "2026-12-19T11:42:18Z",\n  "IngestionLagMinutes": 102.3\n}',
    jsonWalkthrough: [
      'Subtracting CreationTime from BlobContentCreated reveals a 102-minute lag—proving an immediate pull at 10:30 UTC would have missed this record.'
    ],
    commandTitle: 'Track Per-Workload Ingestion Latency in KQL',
    commandSample: 'OfficeActivity\n| where TimeGenerated > ago(24h)\n| extend LagMinutes = datetime_diff("minute", TimeGenerated, todatetime(CreationTime))\n| summarize p50 = percentile(LagMinutes, 50), p95 = percentile(LagMinutes, 95), Events = count() by OfficeWorkload\n| sort by p95 desc',
    commandOutputTitle: 'Sample 24-Hour Latency Baseline',
    commandOutputSample: 'OfficeWorkload       p50  p95  Events\n--------------       ---  ---  ------\nExchange             38   114  19420\nSharePoint           24   72   64110\nAzureActiveDirectory 19   55   8840',
    triageSteps: [
      'Check Get-AdminAuditLogConfig and Microsoft 365 Service Health first whenever logs look unexpectedly empty.',
      'Calculate p50 and p95 lag between CreationTime and SIEM/API ingestion timestamps per workload.',
      'Supplement ultra-recent Exchange or Entra questions with native Entra SigninLogs or Exchange message trace, which arrive faster.',
      'Re-run Purview queries covering the live incident window after 24 hours and deduplicate via RecordId.'
    ],
    verificationChecklist: [
      'Confirm incident closure reports note when the final delayed re-poll completed.',
      'Verify SIEM monitors silent collection drops across all five API content types.',
      'Confirm audit ingestion remains enabled tenant-wide and on target mailboxes.'
    ],
    pitfalls: [
      'Closing an investigation solely on zero hits from the last 60 minutes risks missing delayed MailItemsAccessed or SharePoint events.',
      'Clock skew or local-time misparsing can produce apparent negative ingestion lag values; validate UTC parsing first.'
    ],
    faqs: [
      { q: 'How long can Microsoft 365 audit events take to appear in Purview?', a: 'Many core events arrive within 30 to 90 minutes, though Microsoft documents delays up to 24 hours for certain workloads and peak loads.' },
      { q: 'Which log arrives faster during live triage?', a: 'Native Entra ID Sign-in logs and Exchange message trace often surface recent activity sooner than consolidated Purview search exports.' },
      { q: 'Does Management Activity API avoid all latency?', a: 'No; the API publishes blobs asynchronously too, though automated polling notices new blobs reliably as soon as Microsoft writes them.' }
    ]
  }
];

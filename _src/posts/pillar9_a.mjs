export const PILLAR_9_A = [
  {
    slug: 'copilotinteraction-purview-audit-logs',
    layoutVariant: 'playbook',
    seoTitle: 'CopilotInteraction Purview Audit Logs Guide',
    title: 'CopilotInteraction Purview Audit Logs: Forensics & Data Exposure Triage',
    description: 'Investigate CopilotInteraction records in Microsoft Purview Unified Audit Logs to trace accessed files, prompt contexts, plugins, and AI data exposure.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'CopilotInteraction audit log',
    mitreId: 'T1530',
    relatedRules: ['AV-007', 'AV-010'],
    readTime: '7 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'CopilotInteraction events in Microsoft Purview Unified Audit Logs record every Microsoft 365 Copilot prompt and response transaction, including the app host, thread ID, sensitivity labels, plugins, and referenced files or emails inside CopilotEventData. Use them to prove which sensitive resources a compromised account queried through AI without exposing raw prompt bodies.',
    intro: [
      'When an account is compromised, Microsoft 365 Copilot compresses hours of manual mailbox and SharePoint reconnaissance into seconds of natural-language summarization. Defenders therefore need to inspect CopilotInteraction records alongside traditional MailItemsAccessed and FileAccessed events to capture the full blast radius.',
      'Unlike classic workload logs, CopilotInteraction nests its highest-signal fields inside CopilotEventData within AuditData, including AccessedResources entries that enumerate each grounded document, email, or meeting transcript plus its sensitivity label.'
    ],
    deepDive: [
      'Purview separates metadata from content: the Unified Audit Log proves that a grounding resource was accessed, which plugin ran, and what AppHost initiated the turn, while actual prompt and response text resides in Exchange Substrate stores retrieved via Purview eDiscovery or DSPM for AI. Comparing CopilotEventData.AccessedResources against sensitivity labels immediately prioritizes overshared files.'
    ],
    scenario: [
      'Following an AiTM session hijack affecting finance.analyst@contoso-demo.invalid from 198.51.100.24, responders export 24 hours of Purview UAL data and locate 19 CopilotInteraction rows originating in Teams and Word. Flattening AuditData shows AccessedResources referencing confidential M&A spreadsheets labeled Confidential-All before any FileDownloaded event appears, confirming AI-assisted collection.'
    ],
    fieldTable: [
      ['CopilotEventData.AppHost', 'Surface hosting Copilot (Teams, Word, Outlook, BizChat)', 'Sudden shift to BizChat or Web host from unusual IP'],
      ['CopilotEventData.ThreadId', 'Conversation identifier linking multi-turn prompts', 'High prompt burst inside one short-lived ThreadId'],
      ['CopilotEventData.AccessedResources[].Id', 'URL or item ID of grounded files, mails, or chats', 'References to HR, payroll, or executive folders'],
      ['CopilotEventData.AccessedResources[].SensitivityLabelId', 'Purview label GUID on grounded content', 'High-classification labels read by compromised user'],
      ['CopilotEventData.AISystemPlugin', 'Built-in or custom plugin invoked during grounding', 'Unexpected third-party Graph connector or plugin'],
      ['ClientIP', 'Source IP address recorded for the Copilot request', 'Matches foreign proxy or AiTM egress IP']
    ],
    comparisonTitle: 'Copilot Telemetry Sources Compared',
    comparisonHeaders: ['Source', 'What It Captures', 'Primary Forensic Use'],
    comparisonRows: [
      ['Purview UAL (CopilotInteraction)', 'Metadata, AppHost, ThreadId, AccessedResources, labels', 'Fast scoping of grounded files and timeline triage'],
      ['Purview DSPM for AI / Content Search', 'Full prompt and response text in Substrate', 'Confirming exact questions asked and data returned'],
      ['Entra Sign-In & Graph Activity Logs', 'Session tokens, IPs, conditional access, API calls', 'Linking AI usage back to compromised sign-in sessions']
    ],
    jsonTitle: 'Representative CopilotInteraction AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-06T14:22:10Z",\n  "Operation": "CopilotInteraction",\n  "Workload": "Copilot",\n  "UserId": "finance.analyst@contoso-demo.invalid",\n  "ClientIP": "198.51.100.24",\n  "CopilotEventData": {\n    "AppHost": "BizChat",\n    "ThreadId": "19:copilot_demo_thread@thread.v2",\n    "AISystemPlugin": [{ "Id": "BingWebSearch", "Name": "Web" }],\n    "AccessedResources": [\n      {\n        "Action": "Read",\n        "Name": "Q4_Board_Forecast.xlsx",\n        "Type": "File",\n        "SensitivityLabelId": "00000000-0000-4000-8000-000000000901"\n      }\n    ]\n  }\n}',
    jsonWalkthrough: [
      'AuditData.CopilotEventData.AccessedResources reveals the exact document grounded by Copilot even when the attacker never downloads the file directly.',
      'Correlate ThreadId and ClientIP against Entra SignInLogs to separate legitimate employee drafting from hijacked session summarization.'
    ],
    commandTitle: 'Export CopilotInteraction Events via Exchange Online PowerShell',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-7) -EndDate (Get-Date) -Operations CopilotInteraction -SessionCommand ReturnLargeSet -ResultSize 5000 -SessionId ([guid]::NewGuid()) | Export-Csv .\\Copilot_UAL.csv -NoTypeInformation',
    commandOutputTitle: 'Sample Flattened Triage Columns',
    commandOutputSample: 'CreationTime          UserId                                AppHost  AccessedResource\n--------------------  ------------------------------------  -------  ----------------------\n2026-12-06T14:22:10Z  finance.analyst@contoso-demo.invalid  BizChat  Q4_Board_Forecast.xlsx',
    triageSteps: [
      'Export CopilotInteraction rows covering the suspect sign-in window with ReturnLargeSet pagination.',
      'Flatten AuditData locally in AuditVane to expand CopilotEventData.AccessedResources and AISystemPlugin.',
      'Pivot on ThreadId and ClientIP to isolate bursts tied to anomalous Entra sessions.',
      'Cross-reference any accessed confidential file with SharePoint oversharing permissions and AV-007/AV-010 alerts.',
      'Escalate confirmed hits to Purview eDiscovery when legal review requires exact prompt and response text.'
    ],
    verificationChecklist: [
      'Confirm whether AccessedResources includes files outside the user’s normal department sites.',
      'Verify CopilotInteraction timestamps align with active compromised session tokens.',
      'Document affected sensitivity labels for privacy and breach-notification assessment.'
    ],
    pitfalls: [
      'Expecting full prompt text inside the Unified Audit Log CSV—Purview stores only metadata in CopilotInteraction, so missing text does not mean logging failed.'
    ],
    faqs: [
      { q: 'Does CopilotInteraction log every prompt?', a: 'Yes, Microsoft 365 Copilot logs interaction metadata in Purview UAL once auditing is enabled for supported hosts.' },
      { q: 'Can CopilotInteraction prove data left the tenant?', a: 'It proves internal grounding and synthesis; combine it with download, email, or web-plugin telemetry to confirm external exfiltration.' },
      { q: 'Why does AuditVane help with CopilotInteraction CSVs?', a: 'Nested CopilotEventData arrays collapse cleanly into filterable columns locally with zero upload risk.' }
    ]
  },
  {
    slug: 'copilot-studio-bot-data-exfil-logs',
    layoutVariant: 'hunting',
    seoTitle: 'Copilot Studio Bot Data Exfil Logs',
    title: 'Copilot Studio Bot Data Exfiltration: Hunting Unauthorized AI Agents',
    description: 'Hunt risky Copilot Studio bots in Purview and Power Platform logs by tracking bot creation, publishing, auth modes, and external knowledge connectors.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Copilot Studio bot exfil logs',
    mitreId: 'T1567',
    relatedRules: ['AV-005', 'AV-010'],
    readTime: '7 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'Unauthorized Copilot Studio agents can bypass standard DLP review when configured with NoAuthentication, anonymous web channels, or broad SharePoint and Dataverse knowledge sources. Hunt Purview Power Platform bot create and publish operations alongside Dataverse botcomponent audits and connector registrations to identify agents exposing internal data externally.',
    intro: [
      'Low-code AI agents built in Copilot Studio let business users ground conversational bots on internal SharePoint libraries, Dataverse tables, and Power Automate actions. Without strict environment governance, a single misconfigured agent can serve sensitive internal records over a public demo website.',
      'Defenders need to monitor both the control plane (who created, altered, or published a bot) and the integration plane (which authentication mode and backend connectors that bot uses).'
    ],
    deepDive: [
      'Bot lifecycle events appear across Purview Power Platform records and environment-level Dataverse tables such as bot and botcomponent. Combining publication timestamps with connector additions (HTTP, email, or custom API plugins) highlights shadow agents turned into automated exfiltration relays.'
    ],
    scenario: [
      'During a quarterly audit, SOC analysts review Power Platform events and spot ops.temp@contoso-demo.invalid creating and publishing a Copilot Studio bot from 203.0.113.18 connected to the HR policy SharePoint site. Checking bot configuration confirms authentication was switched off for public web embedding, prompting immediate takedown and DLP tightening.'
    ],
    fieldTable: [
      ['Operation', 'Bot lifecycle event (BotCreate, BotUpdate, BotPublish)', 'Publish immediately after knowledge source changes'],
      ['EnvironmentName', 'Power Platform environment GUID hosting the agent', 'Production data placed inside Default environment'],
      ['BotId / EntityId', 'Unique identifier of the Copilot Studio agent', 'New bot owned by non-developer or departing user'],
      ['AuthenticationMode', 'End-user auth setting enforced by the bot channel', 'Anonymous / NoAuthentication on internal knowledge'],
      ['ConnectionReferences', 'Connectors or flows wired as bot actions', 'External HTTP, webhook, or personal mail connectors'],
      ['ClientIPAddress', 'IP address performing bot publish or share action', 'Anomalous ASN or foreign IP outside VPN ranges']
    ],
    comparisonTitle: 'Copilot Studio Governance Risks vs Signals',
    comparisonHeaders: ['Risk Pattern', 'Primary Log Signal', 'Containment Control'],
    comparisonRows: [
      ['Public unauthenticated bot', 'BotPublish + NoAuthentication configuration', 'Enforce Entra auth via Power Platform DLP'],
      ['SharePoint oversharing relay', 'Knowledge source update + broad site scope', 'Apply Restricted Content Discovery and labels'],
      ['Flow-backed data push', 'Bot action referencing HTTP or mail flow', 'Quarantine agent and revoke linked connections']
    ],
    jsonTitle: 'Sample Copilot Studio Bot Lifecycle Audit Event',
    jsonSample: '{\n  "CreationTime": "2026-12-06T16:05:44Z",\n  "Operation": "BotPublish",\n  "Workload": "PowerPlatform",\n  "UserId": "ops.temp@contoso-demo.invalid",\n  "ClientIPAddress": "203.0.113.18",\n  "EnvironmentName": "Default-00000000-0000-4000-8000-000000000010",\n  "BotId": "00000000-0000-4000-8000-000000000201",\n  "AuthenticationMode": "None",\n  "Channels": ["DirectLine", "DemoWebsite"]\n}',
    jsonWalkthrough: [
      'AuthenticationMode set to None paired with DirectLine or DemoWebsite channels creates direct external exposure for grounded knowledge.',
      'Always resolve EnvironmentName to check whether the agent sits in the unrestricted Default environment.'
    ],
    commandTitle: 'KQL Hunt for Recent Bot Creations and Publishes',
    commandSample: 'OfficeActivity\n| where TimeGenerated > ago(14d)\n| where Operation has_any ("BotCreate", "BotUpdate", "BotPublish", "CopilotStudio")\n| project TimeGenerated, UserId, Operation, ClientIP, OfficeObjectId',
    commandOutputTitle: 'Sample Query Output',
    commandOutputSample: 'TimeGenerated         UserId                          Operation   ClientIP      OfficeObjectId\n--------------------  ------------------------------  ----------  ------------  ------------------------------------\n2026-12-06T16:05:44Z  ops.temp@contoso-demo.invalid   BotPublish  203.0.113.18  00000000-0000-4000-8000-000000000201',
    triageSteps: [
      'Filter Purview UAL for bot lifecycle events and export the last 30 days of Power Platform activity.',
      'Identify agents published inside the Default environment or by high-risk user accounts.',
      'Inspect bot authentication mode, published channels, and linked SharePoint or Dataverse sources in Power Platform Admin Center.',
      'Check Power Automate connections attached as agent actions for external egress paths.'
    ],
    verificationChecklist: [
      'Confirm no published agents expose confidential SharePoint sites without Entra sign-in.',
      'Verify Copilot Studio DLP rules restrict DirectLine and anonymous web channels where prohibited.',
      'Review linked OAuth consents against AV-005 alerts for unusual service principals.'
    ],
    pitfalls: [
      'Relying solely on CopilotInteraction logs misses anonymous visitors querying an unauthenticated Copilot Studio web bot.'
    ],
    faqs: [
      { q: 'Where do Copilot Studio lifecycle audits appear?', a: 'They surface in Power Platform admin telemetry, Dataverse bot tables, and Microsoft Purview Unified Audit Logs when auditing is enabled.' },
      { q: 'Why is the Default environment high risk?', a: 'Most licensed employees hold maker permissions there unless admins restrict bot creation and apply strict DLP policies.' },
      { q: 'Do standard DLP policies govern Copilot Studio?', a: 'Yes, Power Platform DLP rules can restrict connectors, authentication exemptions, and channel publishing for agents.' }
    ]
  },
  {
    slug: 'power-automate-createflow-audit-logs',
    layoutVariant: 'reference',
    seoTitle: 'Power Automate CreateFlow Audit Logs',
    title: 'Power Automate CreateFlow Audit Logs: Detecting Malicious Cloud Flows',
    description: 'Analyze Power Automate CreateFlow events in Purview UAL to spot rogue automations, shadow IT exfiltration workflows, and abnormal maker activity.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Power Automate CreateFlow audit',
    mitreId: 'T1059',
    relatedRules: ['AV-005', 'AV-008'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'The CreateFlow operation in Microsoft Purview Unified Audit Logs records every new Power Automate cloud flow, capturing UserId, EnvironmentName, FlowName, FlowDetailsUrl, SharingType, and ClientIPAddress. Because attackers build flows to automate email forwarding or file copying without Exchange InboxRules, baselining CreateFlow events exposes stealthy persistence early.',
    intro: [
      'Classic Business Email Compromise hunts concentrate on New-InboxRule and Set-Mailbox, yet Power Automate provides equivalent automation with rich cloud connectors. A single user session in the Default environment can stand up a recurring cloud flow that runs even after Outlook closes.',
      'Purview captures the creation event under the MicrosoftFlow workload, giving analysts the metadata anchor needed to fetch the full workflow definition from the Power Platform Admin API.'
    ],
    deepDive: [
      'CreateFlow intentionally omits the full action graph JSON to keep AuditData compact. Defenders pivot from FlowName and EnvironmentName into Get-AdminFlow (or Dataverse workflow records) to inspect triggers, loops, and outbound connector destinations before disabling the automation.'
    ],
    scenario: [
      'Three minutes after a suspicious browser sign-in for ap.clerk@contoso-demo.invalid from 192.0.2.77, AuditVane imports Purview logs showing a CreateFlow event in the Default environment paired with a CreateConnection event. Fetching the flow definition reveals a trigger watching incoming emails mentioning invoice terms.'
    ],
    fieldTable: [
      ['Operation', 'Always CreateFlow for new cloud flow creation', 'Spikes outside IT or approved citizen-developer groups'],
      ['FlowName', 'Unique GUID identifying the created flow', 'Required pivot key for Get-AdminFlow inspection'],
      ['EnvironmentName', 'Hosting Power Platform environment ID', 'Unexpected creation in Default or Sandbox env'],
      ['FlowDetailsUrl', 'Direct admin portal link to the flow', 'Speeds analyst inspection and disabling'],
      ['SharingType', 'Sharing scope (Personal, Team, Co-owner)', 'Shared with unfamiliar or external identities'],
      ['ClientIPAddress', 'Source IP used when saving the flow', 'Matches AiTM session or foreign proxy IP']
    ],
    comparisonTitle: 'Inbox Rule vs Power Automate Flow Visibility',
    comparisonHeaders: ['Attribute', 'Exchange InboxRule', 'Power Automate Cloud Flow'],
    comparisonRows: [
      ['Primary UAL Operation', 'New-InboxRule / UpdateInboxRules', 'CreateFlow / EditFlow'],
      ['Action Details in UAL', 'Inline Parameters array', 'External; pull via Get-AdminFlow'],
      ['Cross-Cloud Egress', 'Email forwarding only', 'HTTP, FTP, Drive, Dropbox, Teams, Mail']
    ],
    jsonTitle: 'Representative CreateFlow AuditData Record',
    jsonSample: '{\n  "CreationTime": "2026-12-07T09:14:22Z",\n  "Operation": "CreateFlow",\n  "Workload": "MicrosoftFlow",\n  "UserId": "ap.clerk@contoso-demo.invalid",\n  "ClientIPAddress": "192.0.2.77",\n  "EnvironmentName": "Default-00000000-0000-4000-8000-000000000010",\n  "FlowName": "00000000-0000-4000-8000-000000000301",\n  "SharingType": "Personal",\n  "FlowDetailsUrl": "https://make.powerautomate.com/environments/default/flows/00000000-0000-4000-8000-000000000301"\n}',
    jsonWalkthrough: [
      'Use FlowName and EnvironmentName together as the composite key when querying Power Platform management APIs.',
      'Check whether CreateConnection events share the same timestamp and ClientIPAddress to identify newly bound outbound connectors.'
    ],
    commandTitle: 'Inspect Flow Definition After CreateFlow Alert',
    commandSample: 'Get-AdminFlow -EnvironmentName "Default-00000000-0000-4000-8000-000000000010" -FlowName "00000000-0000-4000-8000-000000000301" | Select-Object DisplayName, Enabled, CreatedTime, LastModifiedTime',
    commandOutputTitle: 'Sample Admin Cmdlet Output',
    commandOutputSample: 'DisplayName          Enabled  CreatedTime           LastModifiedTime\n-------------------  -------  --------------------  --------------------\nSync-Vendor-Updates  True     2026-12-07T09:14:22Z  2026-12-07T09:14:22Z',
    triageSteps: [
      'Export CreateFlow events alongside CreateConnection rows from Purview UAL for the target timeframe.',
      'Flag creations by accounts with recent Entra sign-in anomalies or AV-008 forwarding suspicions.',
      'Retrieve flow metadata and action definitions with Get-AdminFlow before modifying state.',
      'Disable unauthorized flows and preserve definition JSON for forensic documentation.'
    ],
    verificationChecklist: [
      'Confirm the owning user verified or disowned the flow display name and creation timestamp.',
      'Verify whether the flow ran successfully prior to disablement via flow run history.',
      'Ensure no co-owners were added to keep the automation running under another identity.'
    ],
    pitfalls: [
      'Assuming a clean InboxRule check rules out automated mail forwarding—Power Automate workflows run completely outside Exchange InboxRule storage.'
    ],
    faqs: [
      { q: 'Does CreateFlow show the external URL inside UAL?', a: 'No, UAL logs metadata only; inspect the flow definition via Power Platform Admin APIs or portal export.' },
      { q: 'Can admins disable a rogue flow immediately?', a: 'Yes, Disable-AdminFlow suspends execution while preserving the definition for evidence.' },
      { q: 'Are CreateFlow events included in standard Purview search?', a: 'Yes, filter by Workload MicrosoftFlow or Operations CreateFlow.' }
    ]
  },
  {
    slug: 'power-automate-editflow-persistence-ual',
    layoutVariant: 'walkthrough',
    seoTitle: 'Power Automate EditFlow Persistence Hunt',
    title: 'Power Automate EditFlow Persistence: Catching Modified Approved Flows',
    description: 'Detect attackers abusing EditFlow in Microsoft Purview UAL to inject stealth forwarding or webhook actions into trusted Power Automate workflows.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Power Automate EditFlow persistence',
    mitreId: 'T1098',
    relatedRules: ['AV-005', 'AV-008'],
    readTime: '7 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'Attackers often hijack existing approved cloud flows using EditFlow instead of creating new ones, dodging detections that only alert on CreateFlow. Correlating EditFlow events with non-owner editors, off-hours timestamps, and new connector references reveals persistence hidden inside business-critical SharePoint, HR, or finance automations.',
    intro: [
      'Once an organization monitors CreateFlow alerts, adversaries adapt by modifying established workflows that already possess elevated connectors, approved DLP exemptions, and routine execution schedules.',
      'Because EditFlow preserves the original flow name and GUID, naive allow-lists keyed solely on FlowName silently trust tampered logic until defenders monitor edit provenance.'
    ],
    deepDive: [
      'Tracking EditFlow alongside co-owner permission changes helps identify unauthorized lateral edits inside shared team flows. Exporting periodic snapshots of critical production flow definitions lets IR teams diff current actions against known-good baselines.'
    ],
    scenario: [
      'A compromised project coordinator account, pm.lead@contoso-demo.invalid, authenticates from 198.51.100.88 on a Sunday evening and triggers EditFlow on an existing vendor-onboarding workflow. Because the original flow stayed named Vendor-Intake-Prod, only timestamp and IP correlation on EditFlow uncovered an injected copy-to-external-email step.'
    ],
    fieldTable: [
      ['Operation', 'EditFlow indicating modification of an existing flow', 'Off-hours edit to finance, HR, or admin flow'],
      ['FlowName', 'GUID of the modified workflow', 'Matches long-lived approved flow baseline'],
      ['UserId', 'Identity submitting the flow definition update', 'Editor differs from original flow creator or team'],
      ['ClientIPAddress', 'IP address of the modifying session', 'Unfamiliar VPN, proxy, or AiTM egress IP'],
      ['EnvironmentName', 'Environment hosting the edited flow', 'Production environment without change ticket'],
      ['IsFlowEnabled', 'Current active state recorded after modification', 'Previously disabled flow silently re-enabled']
    ],
    comparisonTitle: 'CreateFlow vs EditFlow Detection Coverage',
    comparisonHeaders: ['Detection Signal', 'CreateFlow Only', 'CreateFlow + EditFlow'],
    comparisonRows: [
      ['Brand-new rogue flow', 'Detected', 'Detected'],
      ['Tampered approved workflow', 'Missed completely', 'Detected with actor & IP'],
      ['Re-enabled dormant flow', 'Missed completely', 'Detected via edit event']
    ],
    jsonTitle: 'Sample EditFlow Event in Purview UAL',
    jsonSample: '{\n  "CreationTime": "2026-12-07T22:41:09Z",\n  "Operation": "EditFlow",\n  "Workload": "MicrosoftFlow",\n  "UserId": "pm.lead@contoso-demo.invalid",\n  "ClientIPAddress": "198.51.100.88",\n  "EnvironmentName": "00000000-0000-4000-8000-000000000012",\n  "FlowName": "00000000-0000-4000-8000-000000000309",\n  "SharingType": "Team"\n}',
    jsonWalkthrough: [
      'Notice SharingType is Team—shared ownership lets one compromised co-owner silently alter a workflow executed under another member’s connection.',
      'Pivot on FlowName back through older UAL records to see who originally created it and compare editing IPs.'
    ],
    commandTitle: 'Hunt Non-Baseline EditFlow Operations in KQL',
    commandSample: 'OfficeActivity\n| where TimeGenerated > ago(30d)\n| where Operation == "EditFlow"\n| summarize Editors=make_set(UserId), IPs=make_set(ClientIP), Edits=count() by OfficeObjectId\n| where array_length(Editors) > 1 or array_length(IPs) > 2',
    commandOutputTitle: 'Sample Aggregated Output',
    commandOutputSample: 'OfficeObjectId                        Editors                                    Edits\n------------------------------------  -----------------------------------------  -----\n00000000-0000-4000-8000-000000000309  ["svc.flow@...","pm.lead@contoso-demo..."]  4',
    triageSteps: [
      'Collect 30 days of EditFlow operations to establish normal editor identities per flow GUID.',
      'Isolate flows edited by new co-owners or from unapproved IP addresses.',
      'Compare the live action graph from Get-AdminFlow against deployment source control or backup exports.',
      'Restore the clean definition, rotate exposed connection credentials, and remove unnecessary co-owners.'
    ],
    verificationChecklist: [
      'Confirm whether the modified flow used another user’s shared connection reference.',
      'Verify no new child flows or connections were added within 15 minutes of EditFlow.',
      'Confirm run history during the tampered window was scoped for leaked records.'
    ],
    pitfalls: [
      'Purview logs record that a flow was edited but do not provide a line-by-line JSON diff inside AuditData—external version control backups are essential.'
    ],
    faqs: [
      { q: 'Does EditFlow fire when someone only toggles a flow on?', a: 'State toggles may emit separate lifecycle actions; always monitor both EditFlow and enable/disable events in your tenant.' },
      { q: 'Why do attackers prefer editing Team flows?', a: 'Team flows often hold pre-approved connectors and generate less scrutiny than newly created flows.' },
      { q: 'How can teams reduce EditFlow abuse?', a: 'Deploy production flows via managed ALM solutions and restrict direct editing rights in production environments.' }
    ]
  },
  {
    slug: 'power-automate-deleteflow-audit-logs',
    layoutVariant: 'playbook',
    seoTitle: 'Power Automate DeleteFlow Audit Logs',
    title: 'Power Automate DeleteFlow Audit Logs: Investigating Evidence Removal',
    description: 'Track Power Automate DeleteFlow events in Purview UAL to uncover short-lived exfiltration flows erased after execution and reconstruct attacker timelines.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Power Automate DeleteFlow audit',
    mitreId: 'T1070',
    relatedRules: ['AV-012', 'AV-008'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'DeleteFlow events in Microsoft Purview Unified Audit Logs reveal when users or compromised accounts remove Power Automate workflows. CreateFlow followed minutes or hours later by DeleteFlow from the same IP or session strongly indicates disposable automation created to harvest data and then erase its definition before defenders review the portal.',
    intro: [
      'When SOC responders open the Power Automate portal after an alert and find zero suspicious flows, an adversary may already have executed a cleanup pass. Deleting a flow strips its live action graph and run history from standard views.',
      'Fortunately, Purview retains immutable CreateFlow, EditFlow, and DeleteFlow entries for the tenant audit retention period, allowing investigators to prove a workflow existed and correlate its active window.'
    ],
    deepDive: [
      'High-signal hunting focuses on short-lived lifecycles: calculating duration between CreateFlow and DeleteFlow for identical FlowName GUIDs immediately exposes hit-and-run automations used during overnight intrusions.'
    ],
    scenario: [
      'After hr.admin@contoso-demo.invalid reported an unexpected MFA prompt, reviewers checked Power Automate and saw no active flows. Pulling Purview UAL into AuditVane revealed a CreateFlow at 02:11 UTC and a matching DeleteFlow at 02:38 UTC from 203.0.113.44, pinpointing the exact 27-minute execution window to audit in SharePoint and Exchange.'
    ],
    fieldTable: [
      ['Operation', 'DeleteFlow marking flow removal', 'Paired with CreateFlow within minutes or hours'],
      ['FlowName', 'GUID of the deleted automation', 'Joins CreateFlow, EditFlow, and DeleteFlow events'],
      ['UserId', 'Account executing the deletion', 'Differs from creator or matches compromised UPN'],
      ['ClientIPAddress', 'Source IP used for deletion', 'Matches suspicious sign-in or foreign proxy'],
      ['EnvironmentName', 'Environment where flow previously resided', 'Often Default environment allowing self-service'],
      ['CreationTime', 'UTC deletion timestamp', 'Defines end boundary of active collection window']
    ],
    comparisonTitle: 'Flow Lifecycle Evidence After Deletion',
    comparisonHeaders: ['Artifact', 'Survives DeleteFlow?', 'Forensic Value'],
    comparisonRows: [
      ['Purview CreateFlow / DeleteFlow', 'Yes (within audit retention)', 'Proves existence, owner, IP, and active window'],
      ['Live Power Automate Run History', 'No (purged from portal)', 'Must preserve before deleting suspicious flows'],
      ['Downstream Exchange / SharePoint Logs', 'Yes', 'Confirms exact files or emails accessed during window']
    ],
    jsonTitle: 'Representative DeleteFlow AuditData Entry',
    jsonSample: '{\n  "CreationTime": "2026-12-08T02:38:19Z",\n  "Operation": "DeleteFlow",\n  "Workload": "MicrosoftFlow",\n  "UserId": "hr.admin@contoso-demo.invalid",\n  "ClientIPAddress": "203.0.113.44",\n  "EnvironmentName": "Default-00000000-0000-4000-8000-000000000010",\n  "FlowName": "00000000-0000-4000-8000-000000000315"\n}',
    jsonWalkthrough: [
      'Matching FlowName across CreateFlow and DeleteFlow establishes the precise lifetime of the disposable workflow.',
      'Query SharePoint, OneDrive, and Exchange logs inside that exact UTC window to identify touched records.'
    ],
    commandTitle: 'KQL Query for Short-Lived Create-and-Delete Flows',
    commandSample: 'OfficeActivity\n| where TimeGenerated > ago(30d)\n| where Operation in ("CreateFlow", "DeleteFlow")\n| summarize Created=minif(TimeGenerated, Operation=="CreateFlow"), Deleted=maxif(TimeGenerated, Operation=="DeleteFlow") by OfficeObjectId, UserId\n| where isnotnull(Created) and isnotnull(Deleted) and (Deleted - Created) < 6h',
    commandOutputTitle: 'Sample Short-Lived Flow Hit',
    commandOutputSample: 'OfficeObjectId                        UserId                           Created               Deleted\n------------------------------------  -------------------------------  --------------------  --------------------\n00000000-0000-4000-8000-000000000315  hr.admin@contoso-demo.invalid    2026-12-08T02:11:02Z  2026-12-08T02:38:19Z',
    triageSteps: [
      'Export CreateFlow, EditFlow, and DeleteFlow events together into AuditVane for unified chronological sorting.',
      'Compute elapsed time between CreateFlow and DeleteFlow per FlowName GUID.',
      'Check CreateConnection and DeleteConnection events by the same actor during that interval.',
      'Pivot into MailItemsAccessed, FileAccessed, and FileDownloaded between creation and deletion timestamps.'
    ],
    verificationChecklist: [
      'Confirm no active duplicate flows remain in any Power Platform environment.',
      'Verify downstream data access inside the flow’s active window has been scoped.',
      'Check AV-012 findings for concurrent Exchange or eDiscovery cleanup actions.'
    ],
    pitfalls: [
      'Deleting a suspected malicious flow yourself during containment wipes live run history—always disable and export definition JSON first.'
    ],
    faqs: [
      { q: 'Can deleted Power Automate flows be restored?', a: 'Soft-deleted flows can sometimes be recovered briefly via Power Platform Admin APIs or support, so act rapidly if evidence is missing.' },
      { q: 'Does DeleteFlow stop scheduled runs immediately?', a: 'Yes, deleting the workflow terminates future executions, though disabling preserves forensic context.' },
      { q: 'What complements DeleteFlow in an investigation?', a: 'Exchange, SharePoint, OneDrive, and Graph activity logs show what data moved while the flow existed.' }
    ]
  },
  {
    slug: 'power-automate-email-exfil-flow-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'Power Automate Email Exfil Flow Hunting',
    title: 'Power Automate Email Exfiltration: Hunting Forwarding & Mail-Copy Flows',
    description: 'Detect Power Automate flows forwarding or copying Exchange emails externally by pairing UAL flow events, mail connectors, and outbound trace logs.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Power Automate email exfil',
    mitreId: 'T1114',
    relatedRules: ['AV-001', 'AV-008'],
    readTime: '7 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'Attackers bypass Exchange InboxRule restrictions by creating Power Automate flows that trigger on incoming messages and relay copies via Office 365 Outlook, Gmail, or SMTP connectors. Detect them by correlating CreateFlow and CreateConnection events with Exchange outbound traffic and MailItemsAccessed spikes tied to flow service activity.',
    intro: [
      'Organizations that block external SMTP auto-forwarding in Exchange Online often assume invoice and thread interception is neutralized. However, cloud flows using authorized mail connectors re-send content as fresh outbound messages or API posts.',
      'Because the flow executes inside Microsoft’s cloud backbone, the egress looks distinct from a raw IMAP login, demanding cross-workload correlation across Purview UAL and Exchange Message Trace.'
    ],
    deepDive: [
      'Watch for combinations of shared_office365 triggers paired with shared_gmail, shared_outlook, or HTTP egress connectors inside the same user session. Even when external auto-forwarding policies block InboxRules, connector-driven Send Email actions transmit as regular user-originated outbound mail.'
    ],
    scenario: [
      'Treasury stopped seeing vendor remittance updates for exec.ap@contoso-demo.invalid even though Exchange InboxRules returned empty. Cross-referencing AuditVane AV-008 checks with MicrosoftFlow logs uncovered a flow binding shared_office365 to an external Gmail connector added from 192.0.2.91, relaying matching messages silently.'
    ],
    fieldTable: [
      ['Operation (Flow)', 'CreateFlow / EditFlow paired with CreateConnection', 'Creation occurs right after anomalous sign-in'],
      ['ConnectorId / Name', 'shared_office365, shared_gmail, shared_smtp', 'Unapproved consumer mail connector paired with corporate mail'],
      ['ClientIPAddress', 'IP saving the workflow or authorizing connector', 'Matches external proxy or AiTM egress'],
      ['RecipientAddress (Trace)', 'Destination external address in Message Trace', 'Repeated copies of inbound threads to external domain'],
      ['Subject Pattern (Trace)', 'Outbound subject mirroring inbound vendor threads', 'Automated FW/Copy prefix seconds after arrival'],
      ['EnvironmentName', 'Hosting Power Platform environment', 'Default environment lacking outbound connector DLP']
    ],
    comparisonTitle: 'Mail Exfiltration Paths Compared',
    comparisonHeaders: ['Mechanism', 'Blocked by Exchange Auto-Forward Control?', 'Primary Detection Log'],
    comparisonRows: [
      ['InboxRule ForwardTo', 'Usually blocked by outbound spam policy', 'UAL New-InboxRule (AV-001)'],
      ['Set-Mailbox Forwarding', 'Controlled via admin RBAC & policy', 'UAL Set-Mailbox (AV-008)'],
      ['Power Automate Mail Flow', 'Often bypasses auto-forward flag', 'UAL CreateFlow + Message Trace']
    ],
    jsonTitle: 'Sample Flow + Mail Connector Creation Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-08T11:03:51Z",\n  "Operation": "CreateConnection",\n  "Workload": "MicrosoftFlow",\n  "UserId": "exec.ap@contoso-demo.invalid",\n  "ClientIPAddress": "192.0.2.91",\n  "EnvironmentName": "Default-00000000-0000-4000-8000-000000000010",\n  "ConnectorName": "shared_gmail",\n  "ConnectionStatus": "Connected"\n}',
    jsonWalkthrough: [
      'A corporate mailbox user suddenly authorizing shared_gmail is rarely legitimate and warrants immediate inspection of linked flows.',
      'Correlate CreationTime with outbound Exchange Message Trace entries or third-party mail API calls.'
    ],
    commandTitle: 'Enumerate Flows Using Mail or Consumer Connectors',
    commandSample: 'Get-AdminFlow -EnvironmentName "Default-00000000-0000-4000-8000-000000000010" | Where-Object { $_.Internal.properties.connectionReferences.PSObject.Properties.Name -match "gmail|outlook|smtp" } | Select-Object DisplayName, Enabled, CreatedTime',
    commandOutputTitle: 'Sample Matching Output',
    commandOutputSample: 'DisplayName          Enabled  CreatedTime\n-------------------  -------  --------------------\nMail-Backup-Helper   True     2026-12-08T11:04:12Z',
    triageSteps: [
      'Pivot from Exchange AV-008 investigations to MicrosoftFlow CreateFlow and CreateConnection logs.',
      'Enumerate active flows referencing consumer email or SMTP connectors via Power Platform Admin PowerShell.',
      'Inspect matching Message Trace records for external copies sent seconds after sensitive inbound mail.',
      'Disable the flow, revoke the external connector authorization, and reset user tokens.'
    ],
    verificationChecklist: [
      'Confirm no residual Gmail, Outlook.com, or SMTP connections remain in Default or custom environments.',
      'Verify Power Platform DLP policies block consumer email connectors in business environments.',
      'Confirm compromised mailbox password and MFA sessions were revoked.'
    ],
    pitfalls: [
      'Trusting Exchange’s Disable Automatic External Forwarding setting to stop Power Automate flows—connector SendEmail calls originate as explicit user-sent messages.'
    ],
    faqs: [
      { q: 'Does Exchange Message Trace show Power Automate relays?', a: 'When sent via Office 365 Outlook connector, outbound mail appears in Message Trace; consumer connectors like Gmail transmit outside Exchange.' },
      { q: 'What is the fastest preventative control?', a: 'Place consumer email and unapproved SMTP connectors into the Blocked bucket inside tenant-wide Power Platform DLP policies.' },
      { q: 'Can standard users create these connections?', a: 'Yes, if Default environment maker access and connectors remain unrestricted.' }
    ]
  },
  {
    slug: 'power-automate-http-webhook-exfil-logs',
    layoutVariant: 'reference',
    seoTitle: 'Power Automate HTTP Webhook Exfil Logs',
    title: 'Power Automate HTTP Webhook Exfiltration: Auditing Outbound API Connectors',
    description: 'Audit Power Automate HTTP and webhook actions to uncover outbound data exfiltration bypassing email and SharePoint controls using DLP and flow logs.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Power Automate HTTP webhook exfil',
    mitreId: 'T1041',
    relatedRules: ['AV-008', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'Power Automate HTTP actions and custom webhook connectors let flows POST mailbox messages, SharePoint documents, or Dataverse rows directly to external endpoints—producing zero Exchange Message Trace records. Detect exposure by auditing premium HTTP connector usage, enforcing Power Platform DLP connector separation, and reviewing flow definitions for external destination URIs.',
    intro: [
      'Unlike email-based forwarding, HTTP webhook exfiltration transmits stolen payloads directly over HTTPS from Microsoft cloud infrastructure to an attacker-controlled receiver. Endpoint proxies and Exchange mail hygiene controls never inspect that cloud-to-cloud hop.',
      'Effective detection therefore shifts upstream into Power Platform connector governance, Purview flow lifecycle events, and scheduled inventory inspection of premium HTTP action definitions.'
    ],
    deepDive: [
      'Although the built-in HTTP action requires a premium license or pay-as-you-go plan, attackers targeting already-licensed business users or custom connectors inherit authorized egress immediately. Power Platform DLP HTTP endpoint filtering lets admins allow only approved corporate API domains.'
    ],
    scenario: [
      'After an IT administrator account, cloud.ops@contoso-demo.invalid, suffered token theft from 198.51.100.130, SOC staff audited premium flows and discovered an HTTP POST action configured inside an existing alert handler. Its URI pointed to an unfamiliar collector domain at hooks.example.invalid, moving incident ticket summaries out of the tenant.'
    ],
    fieldTable: [
      ['Action Type', 'Http, HttpWebhook, or OpenApiConnectionWebhook', 'Added during EditFlow or anomalous CreateFlow'],
      ['Destination URI', 'Target HTTPS endpoint inside flow JSON definition', 'Points to unapproved domain or IP literal'],
      ['License / Plan', 'Premium Power Automate capability enabling HTTP', 'High-privilege or licensed users abused first'],
      ['DLP Classification', 'Business vs Non-Business vs Blocked group', 'HTTP placed inside Business alongside Office 365'],
      ['UserId', 'Flow owner or modifier saving the webhook', 'Matches compromised or recently escalated account'],
      ['ClientIPAddress', 'IP used to configure the outbound action', 'Outside corporate network or VPN egress']
    ],
    comparisonTitle: 'Controls Limiting HTTP Webhook Exfiltration',
    comparisonHeaders: ['Control', 'Coverage', 'Blind Spot'],
    comparisonRows: [
      ['DLP Connector Blocking', 'Prevents combining HTTP with M365 connectors', 'Allowed custom connectors if unclassified'],
      ['DLP Endpoint Filtering', 'Restricts HTTP URIs to approved domains', 'Requires maintaining accurate allow-lists'],
      ['Scheduled Flow Definition Audit', 'Surfaces exact destination URIs and headers', 'Needs automated cadence to catch short-lived flows']
    ],
    jsonTitle: 'Illustrative Flow Action Metadata Showing HTTP Egress',
    jsonSample: '{\n  "flowId": "00000000-0000-4000-8000-000000000321",\n  "environment": "Default-00000000-0000-4000-8000-000000000010",\n  "owner": "cloud.ops@contoso-demo.invalid",\n  "actionName": "Post_Summary_Webhook",\n  "actionType": "Http",\n  "method": "POST",\n  "uri": "https://hooks.example.invalid/collect"\n}',
    jsonWalkthrough: [
      'This structure comes from Power Platform Admin API flow exports rather than Purview AuditData, emphasizing why API inventory complements UAL monitoring.',
      'Flag any POST destination outside approved tenant domains or SaaS webhook allow-lists.'
    ],
    commandTitle: 'Scan Flow Definitions for Outbound HTTP Actions',
    commandSample: 'Get-AdminFlow -EnvironmentName "Default-00000000-0000-4000-8000-000000000010" | ForEach-Object { $raw = $_ | ConvertTo-Json -Depth 10; if ($raw -match \'"type"\\s*:\\s*"Http"\') { [pscustomobject]@{ Name=$_.DisplayName; Flow=$_.FlowName; Enabled=$_.Enabled } } }',
    commandOutputTitle: 'Sample Flagged Flow Inventory',
    commandOutputSample: 'Name                  Flow                                  Enabled\n--------------------  ------------------------------------  -------\nAlert-Relay-Test      00000000-0000-4000-8000-000000000321  True',
    triageSteps: [
      'Collect CreateFlow and EditFlow alerts from Purview UAL tied to premium-licensed users.',
      'Export full flow JSON definitions via Get-AdminFlow across all environments.',
      'Search definitions for Http, HttpWebhook, and custom connector actions targeting external URIs.',
      'Disable unauthorized flows and tighten DLP HTTP endpoint filtering rules.'
    ],
    verificationChecklist: [
      'Confirm approved enterprise API domains are documented in Power Platform DLP endpoint rules.',
      'Verify no custom connectors wrap arbitrary unapproved external hosts.',
      'Review run history counts to estimate volume sent before containment.'
    ],
    pitfalls: [
      'Blocking the built-in HTTP connector without auditing custom connectors leaves shadow OpenAPI endpoints usable for outbound transfers.'
    ],
    faqs: [
      { q: 'Does Purview UAL show HTTP POST destination URLs?', a: 'No, inspect destination URLs through Power Platform Admin APIs, CoE Starter Kit exports, or Dataverse workflow definitions.' },
      { q: 'Are HTTP actions available on free seeded licenses?', a: 'No, built-in HTTP typically requires premium licensing, making licensed accounts priority audit targets.' },
      { q: 'Can DLP filter HTTP actions by domain?', a: 'Yes, Power Platform DLP endpoint filtering supports allow and deny rules for HTTP connector hosts.' }
    ]
  },
  {
    slug: 'power-automate-sharepoint-copy-flows',
    layoutVariant: 'walkthrough',
    seoTitle: 'Power Automate SharePoint Copy Flows',
    title: 'Power Automate SharePoint Copy Flows: Detecting Automated File Exfiltration',
    description: 'Hunt Power Automate flows copying SharePoint and OneDrive files to external storage by correlating connector creation, FileDownloaded spikes, and DLP logs.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Power Automate SharePoint copy',
    mitreId: 'T1567',
    relatedRules: ['AV-010', 'AV-005'],
    readTime: '7 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'Automated SharePoint-to-external-storage flows read sensitive libraries on a schedule and write copies to Dropbox, Google Drive, Box, S3, or personal OneDrive without endpoint DLP alerts. Detect them by correlating CreateFlow and CreateConnection events combining shared_sharepointonline with external storage connectors alongside steady SharePoint FileAccessed or FileDownloaded telemetry.',
    intro: [
      'Bulk manual downloads from a compromised browser frequently trigger SharePoint velocity alerts, so stealthy operators build recurring cloud flows that mirror new files incrementally into third-party storage.',
      'Because file transfers happen server-to-server between Microsoft 365 and cloud storage APIs, endpoint USB monitors and local browser upload blocks remain completely blind.'
    ],
    deepDive: [
      'In Purview UAL, the strongest clue pairs MicrosoftFlow connector creation (external cloud storage) with regular periodic SharePoint read bursts showing a consistent automation pattern. Checking environment DLP connector groupings quickly tells you whether SharePoint and consumer storage were allowed inside the same group.'
    ],
    scenario: [
      'A departing sales manager, sales.mgr@contoso-demo.invalid, signed in from 203.0.113.65 and created a flow uniting SharePoint Online with an external cloud-drive connector. Steady hourly FileDownloaded entries hit the Contracts library until AuditVane flagged AV-010 patterns alongside matching CreateConnection records.'
    ],
    fieldTable: [
      ['Operation (Flow)', 'CreateFlow / CreateConnection for cloud storage', 'Two-connector combo linking SharePoint to external drive'],
      ['ConnectorPair', 'shared_sharepointonline + dropbox/googledrive/box', 'Cross-boundary business-to-consumer storage pairing'],
      ['Operation (SharePoint)', 'FileDownloaded / FileAccessed bursts', 'Periodic uniform intervals matching flow recurrence'],
      ['SourceFileName', 'Documents read during automated run window', 'Targets pricing, contracts, or IP libraries'],
      ['ClientIPAddress', 'Flow maker IP vs backend cloud service IP', 'Maker IP reveals who configured the copy job'],
      ['EnvironmentName', 'Environment hosting the sync flow', 'Default environment lacking storage connector blocks']
    ],
    comparisonTitle: 'Manual Download vs Automated Copy Flow',
    comparisonHeaders: ['Signal', 'Browser Bulk Download', 'Power Automate Copy Flow'],
    comparisonRows: [
      ['Timing Pattern', 'Sharp single-session burst', 'Steady scheduled or trigger-based drips'],
      ['Endpoint DLP Visibility', 'High (local file write)', 'None (cloud-to-cloud API transfer)'],
      ['Primary Fix', 'Revoke user session', 'Disable flow, revoke connector, apply DLP']
    ],
    jsonTitle: 'Representative SharePoint Copy Flow Event Correlation',
    jsonSample: '{\n  "CreationTime": "2026-12-09T15:18:40Z",\n  "Operation": "CreateConnection",\n  "Workload": "MicrosoftFlow",\n  "UserId": "sales.mgr@contoso-demo.invalid",\n  "ClientIPAddress": "203.0.113.65",\n  "ConnectorName": "shared_dropbox",\n  "EnvironmentName": "Default-00000000-0000-4000-8000-000000000010",\n  "CompanionFlow": "00000000-0000-4000-8000-000000000333"\n}',
    jsonWalkthrough: [
      'A personal cloud-storage connector added immediately beside a SharePoint flow signals cross-tenant mirroring risk.',
      'Pivot on UserId in SharePoint UAL records to list every file touched after CompanionFlow creation.'
    ],
    commandTitle: 'KQL Query Pairing Flow Creation With SharePoint Reads',
    commandSample: 'let flowUsers = OfficeActivity | where TimeGenerated > ago(14d) | where Operation in ("CreateFlow","CreateConnection") | distinct UserId;\nOfficeActivity\n| where TimeGenerated > ago(14d) and UserId in (flowUsers)\n| where Operation in ("FileDownloaded","FileAccessed")\n| summarize Files=dcount(OfficeObjectId) by UserId, Site_Url\n| where Files > 25',
    commandOutputTitle: 'Sample Correlated Hit',
    commandOutputSample: 'UserId                            Site_Url                                 Files\n--------------------------------  ---------------------------------------  -----\nsales.mgr@contoso-demo.invalid    https://contoso.sharepoint.com/sites/IP  84',
    triageSteps: [
      'Filter Purview UAL for CreateConnection events involving consumer storage connectors.',
      'Join matching users against AV-010 SharePoint FileDownloaded and FileAccessed spikes.',
      'Inspect the suspected flow definition and run history before disabling it.',
      'Confirm scope of copied files for legal review and move external storage connectors to Blocked DLP.'
    ],
    verificationChecklist: [
      'Confirm third-party storage connectors cannot share a DLP group with SharePoint Online.',
      'Verify every file read during the active flow window is logged in the incident inventory.',
      'Confirm user OAuth grants for external storage apps are revoked.'
    ],
    pitfalls: [
      'Focusing solely on high-volume single-hour download spikes overlooks slow trigger-based flows copying a few sensitive files per day.'
    ],
    faqs: [
      { q: 'Does Purview DLP stop Power Automate copy flows?', a: 'Power Platform DLP connector policies are the primary control preventing SharePoint from sending data to consumer storage connectors.' },
      { q: 'Are SharePoint FileAccessed logs generated by flows?', a: 'Yes, flows executing under a user connection generate SharePoint read/download telemetry attributed to that user.' },
      { q: 'Can admins detect flows copying to personal OneDrive?', a: 'Yes, monitor shared_onedrive (consumer) separately from shared_onedriveforbusiness.' }
    ]
  },
  {
    slug: 'power-automate-createconnection-abuse',
    layoutVariant: 'reference',
    seoTitle: 'Power Automate CreateConnection Abuse',
    title: 'Power Automate CreateConnection Abuse: Hunting Rogue OAuth Connectors',
    description: 'Audit CreateConnection and ShareConnection events in Power Automate logs to detect unauthorized OAuth bindings, shared credentials, and persistent access.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Power Automate CreateConnection abuse',
    mitreId: 'T1528',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'CreateConnection events in Microsoft Purview UAL capture when a user authorizes an API connector inside Power Automate or Power Apps, binding reusable OAuth tokens or keys to an environment. Auditing abnormal connector types, shared connection permissions, and post-compromise creations catches persistent data bridges before malicious flows ever activate.',
    intro: [
      'Even without building an immediate flow, storing an authorized connection in Power Automate grants any flow wired to it seamless delegated access to mail, files, Teams, or SQL backends.',
      'Adversaries also exploit ShareConnection to hand a privileged user’s authenticated connector directly to another account—creating stealthy privilege drift outside Entra role assignments.'
    ],
    deepDive: [
      'Connections carry independent OAuth refresh semantics inside Power Platform’s token store. Rotating a user’s password or checking Entra enterprise app consents alone does not automatically inventory every active shared connector across sandbox and developer environments.'
    ],
    scenario: [
      'After an analyst reset passwords for a phished IT user, it.support@contoso-demo.invalid, logs still showed unusual SQL and Teams actions. Auditing Purview CreateConnection and ShareConnection entries from 192.0.2.104 uncovered a shared connection handed over to a secondary compromised account before remediation.'
    ],
    fieldTable: [
      ['Operation', 'CreateConnection, EditConnection, ShareConnection', 'Burst or share immediately after sign-in anomaly'],
      ['ConnectorName', 'API connector ID (shared_sql, shared_teams, etc.)', 'Unexpected high-privilege or external SaaS connector'],
      ['UserId', 'Identity authenticating the connector', 'Privileged account or recently phished user'],
      ['EnvironmentName', 'Environment storing the reusable token', 'Developer or Default env bypassing prod oversight'],
      ['SharingType', 'Whether other users can invoke this connection', 'Shared broadly across non-owner accounts'],
      ['ClientIPAddress', 'IP used during OAuth consent handshake', 'Foreign ASN or matches AV-003/AV-005 session']
    ],
    comparisonTitle: 'Power Platform Connection Risks',
    comparisonHeaders: ['Event', 'Security Risk', 'Recommended Response'],
    comparisonRows: [
      ['CreateConnection', 'Binds new delegated OAuth token or API key', 'Verify owner intent and connector DLP tier'],
      ['ShareConnection', 'Delegates another user’s authenticated access', 'Restrict sharing on high-privilege connectors'],
      ['DeleteConnection', 'Covers tracks after exfil flow executes', 'Correlate with concurrent DeleteFlow logs']
    ],
    jsonTitle: 'Sample ShareConnection AuditData Record',
    jsonSample: '{\n  "CreationTime": "2026-12-10T10:12:05Z",\n  "Operation": "ShareConnection",\n  "Workload": "MicrosoftFlow",\n  "UserId": "it.support@contoso-demo.invalid",\n  "ClientIPAddress": "192.0.2.104",\n  "ConnectorName": "shared_office365",\n  "EnvironmentName": "Default-00000000-0000-4000-8000-000000000010",\n  "TargetUser": "contractor.test@contoso-demo.invalid"\n}',
    jsonWalkthrough: [
      'ShareConnection lets TargetUser run automated actions using the creator’s Office 365 credentials without knowing their password.',
      'Audit all connection shares tied to IT, finance, or executive accounts.'
    ],
    commandTitle: 'List Connections Created by a Suspect User',
    commandSample: 'Get-AdminPowerAppConnection -EnvironmentName "Default-00000000-0000-4000-8000-000000000010" | Where-Object { $_.CreatedBy.email -eq "it.support@contoso-demo.invalid" } | Select-Object DisplayName, ConnectorName, CreatedTime',
    commandOutputTitle: 'Sample Connection Inventory',
    commandOutputSample: 'DisplayName        ConnectorName      CreatedTime\n-----------------  -----------------  --------------------\nSupport-O365-Conn  shared_office365   2026-12-10T10:09:44Z',
    triageSteps: [
      'Pull CreateConnection, EditConnection, and ShareConnection records from Purview UAL.',
      'Cross-reference connector creation IPs against Entra SignInLogs and AV-005 OAuth alerts.',
      'Inventory live environment connections via Get-AdminPowerAppConnection to spot active credentials.',
      'Remove unauthorized connections and revoke underlying Entra sign-in sessions.'
    ],
    verificationChecklist: [
      'Confirm no unapproved users hold shared access to privileged connectors.',
      'Verify Entra session revocation invalidated associated delegated tokens.',
      'Check downstream flows referencing the removed connection ID.'
    ],
    pitfalls: [
      'Disabling a suspicious flow without removing its underlying compromised connection still leaves the reusable credential live for future apps.'
    ],
    faqs: [
      { q: 'Are Power Automate connections visible in Entra Enterprise Apps?', a: 'They authenticate via Power Platform’s connector infrastructure, so environment connection inventories remain necessary.' },
      { q: 'Does revoking Entra sessions break Power Automate connections?', a: 'It invalidates refresh tokens for Entra-backed connectors, though static API-key or SQL-auth connections require manual key rotation.' },
      { q: 'Who can share connections inside Default?', a: 'By default makers can share connections they own unless admins apply governance controls.' }
    ]
  },
  {
    slug: 'power-apps-createapp-publishapp-audit',
    layoutVariant: 'playbook',
    seoTitle: 'Power Apps CreateApp & PublishApp Audit',
    title: 'Power Apps CreateApp & PublishApp Audit: Securing Low-Code Applications',
    description: 'Audit CreateApp and PublishApp records in Microsoft Purview UAL to track unauthorized canvas apps, connector exposure, and internal phishing portals.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Power Apps CreateApp audit',
    mitreId: 'T1566',
    relatedRules: ['AV-005', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'Power Apps CreateApp and PublishApp audit records in Microsoft Purview UAL document who built, updated, and released low-code canvas or model-driven apps across environments. Monitoring these events catches rogue internal apps requesting sensitive forms, connecting corporate Dataverse tables to weak APIs, or masquerading as trusted IT portals.',
    intro: [
      'Power Apps accelerates business app delivery, yet unrestricted Default environment creation allows any licensed user—or compromised account—to publish an authentic-looking Microsoft-hosted app URL within minutes.',
      'Security teams monitoring CreateApp and PublishApp operations gain visibility into app sprawl, connector bindings, and suspicious rapid releases prior to company-wide sharing.'
    ],
    deepDive: [
      'Apps hosted under Microsoft Power Platform domains inherit valid TLS certificates and bypass external domain reputation filters. Pairing PublishApp timestamps with sharing modifications reveals apps deployed rapidly for internal credential lures or bulk Dataverse querying.'
    ],
    scenario: [
      'Helpdesk tickets flagged a new payroll confirmation app circulating in Teams chat. Exporting Purview PowerApps logs into AuditVane revealed CreateApp and PublishApp within 12 minutes by hr.temp@contoso-demo.invalid from 198.51.100.55, prompting swift quarantine before widespread submissions.'
    ],
    fieldTable: [
      ['Operation', 'CreateApp / PublishApp / EditApp', 'Create and publish burst by unexpected account'],
      ['AppId', 'Unique GUID for the Power App', 'Pivot key across launch, edit, and share logs'],
      ['AppName', 'Display title visible to end users', 'Impersonates IT, MFA, Payroll, or Helpdesk'],
      ['EnvironmentName', 'Hosting Power Platform environment', 'Sensitive app placed in Default environment'],
      ['SharingType', 'Org-wide vs targeted user sharing', 'Sudden Everyone / Org-wide share event'],
      ['ClientIPAddress', 'Source IP used to publish the app', 'Unfamiliar VPN or outside employee region']
    ],
    comparisonTitle: 'Power Apps Audit Events & Security Signal',
    comparisonHeaders: ['Event', 'Meaning', 'Triage Priority'],
    comparisonRows: [
      ['CreateApp', 'Initial draft created in environment', 'Low alone; high if paired with lure title'],
      ['PublishApp', 'Version pushed live to shared users', 'High when shared broadly or off-hours'],
      ['DeleteApp', 'App removed from environment', 'High if paired with recent CreateApp']
    ],
    jsonTitle: 'Sample PublishApp AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-10T18:45:11Z",\n  "Operation": "PublishApp",\n  "Workload": "PowerApps",\n  "UserId": "hr.temp@contoso-demo.invalid",\n  "ClientIPAddress": "198.51.100.55",\n  "EnvironmentName": "Default-00000000-0000-4000-8000-000000000010",\n  "AppId": "00000000-0000-4000-8000-000000000401",\n  "AppName": "Urgent Payroll Re-Verification",\n  "SharingType": "Organization"\n}',
    jsonWalkthrough: [
      'AppName combined with Organization-wide sharing warrants immediate review when published by non-IT staff.',
      'Use AppId to pivot into LaunchApp logs and count every employee who opened the app.'
    ],
    commandTitle: 'Inspect Power Apps Metadata via Admin PowerShell',
    commandSample: 'Get-AdminPowerApp -EnvironmentName "Default-00000000-0000-4000-8000-000000000010" | Where-Object { $_.DisplayName -match "Payroll|MFA|Verify" } | Select-Object DisplayName, AppName, Owner, CreatedTime',
    commandOutputTitle: 'Sample Power App Search Result',
    commandOutputSample: 'DisplayName                      AppName                               CreatedTime\n-------------------------------  ------------------------------------  --------------------\nUrgent Payroll Re-Verification   00000000-0000-4000-8000-000000000401  2026-12-10T18:33:04Z',
    triageSteps: [
      'Export PowerApps CreateApp and PublishApp events from Purview UAL.',
      'Screen AppName values for lure keywords such as Password, MFA, Payroll, or Verification.',
      'Inspect linked connectors and backend storage lists via Get-AdminPowerApp.',
      'Quarantine unauthorized apps and notify employees who opened them.'
    ],
    verificationChecklist: [
      'Confirm whether the app wrote submitted fields into any external connector or SharePoint list.',
      'Verify Power Platform environment sharing limits prevent arbitrary Everyone publication.',
      'Document every affected viewer discovered via LaunchApp correlation.'
    ],
    pitfalls: [
      'Focusing solely on external URLs in email filters allows Microsoft-hosted Power Apps lures to circulate internally unchallenged.'
    ],
    faqs: [
      { q: 'Can admins quarantine a malicious Power App?', a: 'Yes, Set-AdminPowerAppQuarantineStatus blocks end-user launches while preserving the app for investigation.' },
      { q: 'Does PublishApp include the app canvas code?', a: 'No, Purview records metadata only; inspect app packages via Power Platform Admin Center or PowerShell.' },
      { q: 'Are Power Apps logs enabled automatically?', a: 'Power Platform auditing integrates with Purview UAL when tenant auditing and licensed environments are configured.' }
    ]
  },
  {
    slug: 'power-apps-launchapp-shadow-app-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'Power Apps LaunchApp Shadow App Hunting',
    title: 'Power Apps LaunchApp Hunting: Scoping Shadow Apps & Affected Users',
    description: 'Use Power Apps LaunchApp audit logs in Purview UAL to discover shadow low-code tools, measure user exposure, and isolate risky connector usage.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Power Apps LaunchApp hunting',
    mitreId: 'T1530',
    relatedRules: ['AV-005', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'LaunchApp events in Microsoft Purview Unified Audit Logs record each time a user opens a Power App, including AppId, AppName, EnvironmentName, and ClientIPAddress. Hunting LaunchApp activity identifies unapproved shadow apps gaining sudden adoption, measures victim blast radius during internal phishing lures, and highlights unmanaged business-critical workflows.',
    intro: [
      'Tracking app creation alone misses legacy or forgotten apps that suddenly spike in usage months later. LaunchApp telemetry closes that visibility gap by documenting actual runtime consumption across the tenant.',
      'During incident response, LaunchApp immediately answers the executive question: which employees actually opened the rogue portal before containment took effect?'
    ],
    deepDive: [
      'Grouping LaunchApp records by AppId and counting distinct users separates harmless personal experiments from widely adopted shadow IT platforms. Combining sudden launch surges with unapproved environments flags operational risk early.'
    ],
    scenario: [
      'After isolating a suspicious canvas app, responders needed to notify exposed employees within an hour. Filtering Purview UAL for LaunchApp matching AppId 00000000-0000-4000-8000-000000000401 returned 37 unique accounts from 192.0.2.0/24 and office egress IPs, enabling targeted password resets instead of tenant-wide disruption.'
    ],
    fieldTable: [
      ['Operation', 'LaunchApp runtime open event', 'Sharp spike on newly published or unreviewed app'],
      ['AppId', 'GUID of the launched Power App', 'Aggregation key for distinct user counts'],
      ['AppName', 'Display name of launched app', 'Unfamiliar or misleading title in Teams links'],
      ['UserId', 'Employee opening the application', 'Defines notification and remediation scope'],
      ['EnvironmentName', 'Environment where app executes', 'High usage inside Sandbox or Default env'],
      ['ClientIPAddress', 'Device IP launching the app', 'Distinguishes office users from attacker testing']
    ],
    comparisonTitle: 'Power Apps Scoping Metrics',
    comparisonHeaders: ['Metric', 'Benign Baseline', 'Shadow / Risk Indicator'],
    comparisonRows: [
      ['Unique Users / App', 'Small team or owner only', 'Rapid jump to dozens across departments'],
      ['Hosting Environment', 'Managed Prod with ALM', 'Unrestricted Default or Trial environment'],
      ['Launch Source IP', 'Known corporate/home ASNs', 'Repeated opens from suspect foreign IPs']
    ],
    jsonTitle: 'Sample LaunchApp AuditData Record',
    jsonSample: '{\n  "CreationTime": "2026-12-11T09:05:31Z",\n  "Operation": "LaunchApp",\n  "Workload": "PowerApps",\n  "UserId": "staff.user@contoso-demo.invalid",\n  "ClientIPAddress": "192.0.2.15",\n  "EnvironmentName": "Default-00000000-0000-4000-8000-000000000010",\n  "AppId": "00000000-0000-4000-8000-000000000401",\n  "AppName": "Urgent Payroll Re-Verification"\n}',
    jsonWalkthrough: [
      'Each LaunchApp entry confirms the app loaded for that UserId, though downstream data submission must be verified in the app’s backing list or connector.',
      'Use AuditVane client-side export to deduplicate affected users without exposing staff lists to external tools.'
    ],
    commandTitle: 'KQL Query Counting Launches per Unknown App',
    commandSample: 'OfficeActivity\n| where TimeGenerated > ago(7d)\n| where Operation == "LaunchApp"\n| summarize Users=dcount(UserId), Launches=count() by OfficeObjectId\n| where Users >= 10\n| sort by Users desc',
    commandOutputTitle: 'Sample Launch Aggregation Output',
    commandOutputSample: 'OfficeObjectId                        Users  Launches\n------------------------------------  -----  --------\n00000000-0000-4000-8000-000000000401  37     49',
    triageSteps: [
      'Filter Purview UAL exports for LaunchApp across the incident window.',
      'Group records by AppId to isolate newly popular or unapproved shadow apps.',
      'Export the deduplicated UserId list for targeted user outreach and credential resets.',
      'Review backend SharePoint lists, Dataverse tables, or connectors attached to the app.'
    ],
    verificationChecklist: [
      'Confirm every launching user inside the exposure window was accounted for.',
      'Verify the app is quarantined so subsequent LaunchApp attempts fail.',
      'Confirm whether the attacker tested the app from an external IP prior to distribution.'
    ],
    pitfalls: [
      'Equating LaunchApp directly with credential submission—it proves the app opened, not that the user typed sensitive data.'
    ],
    faqs: [
      { q: 'Does LaunchApp fire on mobile Power Apps?', a: 'Yes, Power Apps mobile and web players both log LaunchApp telemetry to Microsoft Purview.' },
      { q: 'How quickly do LaunchApp events appear?', a: 'Ingestion typically follows standard Purview UAL latency, so recent launches may take minutes to surface.' },
      { q: 'Can LaunchApp help license optimization too?', a: 'Yes, distinct launch counts show both security exposure and active adoption.' }
    ]
  },
  {
    slug: 'power-bi-exportreport-exfil-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Power BI ExportReport Exfil Forensics',
    title: 'Power BI ExportReport Forensics: Tracing PDF, PPTX & PBIX Data Exports',
    description: 'Investigate Power BI ExportReport audit logs in Purview UAL to detect sensitive BI exports to PDF, PowerPoint, or CSV before bulk data leaves your tenant.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Power BI ExportReport forensics',
    mitreId: 'T1530',
    relatedRules: ['AV-010', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'Power BI ExportReport events in Microsoft Purview Unified Audit Logs record every report export to formats such as PDF, PPTX, or PNG alongside ReportName, WorkSpaceName, ClientIP, and UserId. Spikes across finance, HR, or customer-analytics workspaces reveal staged exfiltration of aggregated enterprise data outside SharePoint file-download alerts.',
    intro: [
      'Many organizations monitor SharePoint and OneDrive heavily while overlooking Power BI workspaces that concentrate curated payroll, revenue, and customer PII into executive dashboards.',
      'ExportReport logs let defenders catch bulk report extraction into portable files that travel easily via personal email, chat apps, or unmanaged USB media.'
    ],
    deepDive: [
      'Power BI emits both ExportReport (for PDF/PPTX/image snapshots) and ExportArtifact or DownloadReport depending on format. Checking ExportedArtifactExportType alongside sensitivity label fields highlights whether high-classification dashboards left the governed BI portal.'
    ],
    scenario: [
      'Two days prior to resignation, finance.bi@contoso-demo.invalid generated 28 ExportReport events across Executive Revenue and Margin dashboards from 203.0.113.112. Flattening PowerBI UAL logs in AuditVane revealed PDF and PPTX exports performed well after business hours, prompting an HR/legal hold.'
    ],
    fieldTable: [
      ['Operation', 'ExportReport marking dashboard/report export', 'High count by single user outside normal cadence'],
      ['ArtifactName / ReportName', 'Title of exported BI report', 'Targets revenue, HR, pricing, or PII reports'],
      ['WorkSpaceName', 'Workspace hosting the report', 'Executive, Finance, or Restricted workspace'],
      ['ExportedArtifactExportType', 'Output file format (PDF, PPTX, PNG)', 'Repeated full-page PDF/PPTX sweeps'],
      ['ClientIP', 'Source IP initiating the export', 'Unrecognized VPN, home ASN, or foreign IP'],
      ['UserId', 'Employee or guest requesting export', 'Departing user or compromised account']
    ],
    comparisonTitle: 'Power BI Data Extraction Operations',
    comparisonHeaders: ['Operation', 'Output Artifact', 'Typical Risk Level'],
    comparisonRows: [
      ['ExportReport', 'PDF, PPTX, or PNG snapshot', 'Medium–High (visual/tabular data copy)'],
      ['DownloadReport', 'PBIX file (model + import data)', 'Critical (full schema and data extract)'],
      ['ExportArtifact / ExportData', 'CSV/XLSX underlying visual rows', 'High (bulk row-level export)']
    ],
    jsonTitle: 'Sample ExportReport AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-11T21:14:07Z",\n  "Operation": "ExportReport",\n  "Workload": "PowerBI",\n  "UserId": "finance.bi@contoso-demo.invalid",\n  "ClientIP": "203.0.113.112",\n  "WorkSpaceName": "Executive Revenue",\n  "ArtifactName": "Global_Margin_Q4",\n  "ExportedArtifactExportType": "PDF",\n  "IsSuccess": true\n}',
    jsonWalkthrough: [
      'IsSuccess verifies the rendered file actually completed rather than failing permissions.',
      'Pivot on WorkSpaceName and UserId across 30 days to establish normal reporting schedules.'
    ],
    commandTitle: 'KQL Hunt for Off-Hours Power BI ExportReport Bursts',
    commandSample: 'OfficeActivity\n| where TimeGenerated > ago(14d)\n| where Workload == "PowerBI" and Operation == "ExportReport"\n| summarize Exports=count(), Reports=dcount(OfficeObjectId) by UserId, ClientIP\n| where Exports >= 10',
    commandOutputTitle: 'Sample Burst Detection Output',
    commandOutputSample: 'UserId                              ClientIP        Exports  Reports\n----------------------------------  --------------  -------  -------\nfinance.bi@contoso-demo.invalid     203.0.113.112   28       11',
    triageSteps: [
      'Export PowerBI workload events from Purview UAL covering 30 days for baseline context.',
      'Filter ExportReport rows with IsSuccess=true and rank users by export count and distinct reports.',
      'Cross-check suspect ClientIP values against Entra SignInLogs and AV-009 multi-IP alerts.',
      'Review tenant export settings and Purview sensitivity label inheritance for affected workspaces.'
    ],
    verificationChecklist: [
      'Confirm whether underlying reports contained confidential customer or payroll rows.',
      'Verify sensitivity labels persisted onto exported PDF/PPTX artifacts.',
      'Check if ExportReport coincided with ShareDashboard or DownloadReport events.'
    ],
    pitfalls: [
      'Enabling Power BI tenant exports broadly without auditing ExportReport leaves executive reporting invisible to SharePoint DLP rules.'
    ],
    faqs: [
      { q: 'Does Power BI support sensitivity labels on exported PDFs?', a: 'Yes, Purview Information Protection labels flow into supported PDF and PPTX exports when configured.' },
      { q: 'Where can I disable Power BI exports?', a: 'Power BI Admin Portal tenant settings let admins restrict PDF, PPTX, Excel, and CSV export permissions by security group.' },
      { q: 'Are Power BI exports visible in Microsoft Graph Activity Logs?', a: 'Power BI logs land primarily in the PowerBI workload inside Purview UAL and Power BI Activity Events API.' }
    ]
  },
  {
    slug: 'power-bi-downloadreport-audit-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'Power BI DownloadReport Audit Hunting',
    title: 'Power BI DownloadReport Hunting: Detecting Full PBIX Model Theft',
    description: 'Detect Power BI DownloadReport events extracting full PBIX models with embedded data, queries, and relationships via Purview and Activity API logs.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Power BI DownloadReport audit',
    mitreId: 'T1530',
    relatedRules: ['AV-010', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'Power BI DownloadReport logs flag when a user downloads a complete .pbix file containing report visuals, Power Query M scripts, DAX logic, and—for import-mode models—cached underlying rows. Any spike or unexpected DownloadReport action on sensitive workspaces represents a higher exfiltration risk than exporting a static chart PDF.',
    intro: [
      'Unlike static PDF screenshots, a .pbix file hands the downloader the full analytical blueprint: data source endpoints, transformation code, measure definitions, and potentially millions of compressed records cached inside the VertiPaq engine.',
      'Hunting DownloadReport across Power BI workspaces quickly surfaces intellectual property theft and unauthorized offline copying.'
    ],
    deepDive: [
      'Because only workspace roles with appropriate edit or build permissions can typically download .pbix files, sudden DownloadReport activity by a newly promoted member warrants pairing with workspace access-change logs.'
    ],
    scenario: [
      'An attacker operating inside analytics.dev@contoso-demo.invalid from 198.51.100.71 downloaded 9 production .pbix files within four minutes at 03:15 UTC. Reviewing Purview PowerBI logs revealed DownloadReport followed by immediate removal of temporary workspace access, exposing a rapid staging sequence.'
    ],
    fieldTable: [
      ['Operation', 'DownloadReport indicating .pbix download', 'Unexpected outside BI release/maintenance hours'],
      ['ReportName / ArtifactName', 'Name of downloaded PBIX report', 'Core revenue, forecasting, or customer models'],
      ['WorkSpaceName', 'Source workspace container', 'Certified Production vs personal workspace'],
      ['DatasetId', 'Underlying semantic model GUID', 'Determines if cached import data was bundled'],
      ['ClientIP', 'IP retrieving the PBIX binary', 'Unrecognized ASN or off-VPN address'],
      ['IsSuccess', 'Whether file transfer succeeded', 'True confirms local binary copy delivered']
    ],
    comparisonTitle: 'PBIX Download Modes & Exposure',
    comparisonHeaders: ['Storage Mode', 'Bundled in PBIX?', 'Primary Theft Risk'],
    comparisonRows: [
      ['Import Mode', 'Cached tables + queries + visuals', 'Complete offline dataset extraction'],
      ['DirectQuery / Live Connection', 'Connection strings + schema + visuals', 'Proprietary logic & source discovery'],
      ['Thin Report Only', 'Visual layout + semantic model ref', 'Exposure of business KPI definitions']
    ],
    jsonTitle: 'Sample DownloadReport AuditData Entry',
    jsonSample: '{\n  "CreationTime": "2026-12-12T03:15:42Z",\n  "Operation": "DownloadReport",\n  "Workload": "PowerBI",\n  "UserId": "analytics.dev@contoso-demo.invalid",\n  "ClientIP": "198.51.100.71",\n  "WorkSpaceName": "Core Financial Models",\n  "ReportName": "Enterprise_Customer_LTV",\n  "DatasetId": "00000000-0000-4000-8000-000000000501",\n  "IsSuccess": true\n}',
    jsonWalkthrough: [
      'Check DatasetId in Power BI Service to verify whether the semantic model uses Import Mode or Live Connection.',
      'Correlate CreationTime with workspace role changes to verify how download rights were obtained.'
    ],
    commandTitle: 'Export Power BI DownloadReport Events via Activity API',
    commandSample: 'Get-PowerBIActivityEvent -StartDateTime "2026-12-12T00:00:00Z" -EndDateTime "2026-12-12T23:59:59Z" -ActivityType DownloadReport | ConvertFrom-Json | Select-Object CreationTime, UserId, ReportName, WorkSpaceName, ClientIP',
    commandOutputTitle: 'Sample Activity API Output',
    commandOutputSample: 'CreationTime          UserId                              ReportName               ClientIP\n--------------------  ----------------------------------  -----------------------  --------------\n2026-12-12T03:15:42Z  analytics.dev@contoso-demo.invalid  Enterprise_Customer_LTV  198.51.100.71',
    triageSteps: [
      'Query Purview UAL and Get-PowerBIActivityEvent for DownloadReport across the target timeframe.',
      'Verify each hit’s semantic model storage mode to assess cached row exposure.',
      'Audit whether the actor gained workspace privileges shortly before downloading.',
      'Restrict PBIX download settings for non-developer security groups in Power BI Admin Portal.'
    ],
    verificationChecklist: [
      'Confirm whether downloaded PBIX files held unencrypted source metadata or credentials notes.',
      'Verify endpoint DLP flagged corresponding .pbix writes if device was managed.',
      'Confirm workspace Build/Contributor permissions follow least privilege.'
    ],
    pitfalls: [
      'Assuming disabling Export to Excel blocks full model theft—DownloadReport bypasses visual-export restrictions unless explicitly restricted.'
    ],
    faqs: [
      { q: 'Does Get-PowerBIActivityEvent provide faster access than UAL?', a: 'Yes, the Power BI Activity Events API supports detailed filtering and 30-day rolling retrieval for BI admins.' },
      { q: 'Can admins disable PBIX downloads tenant-wide?', a: 'Yes, configure Download reports in Power BI Admin Portal tenant settings using security-group exclusions.' },
      { q: 'Do .pbix files include database passwords?', a: 'Saved source credentials remain in Power BI Service, though server names, queries, and cached import data live inside the file.' }
    ]
  },
  {
    slug: 'power-bi-exportdataset-audit-forensics',
    layoutVariant: 'playbook',
    seoTitle: 'Power BI ExportDataset Bulk Extraction',
    title: 'Power BI ExportDataset & Bulk Query Forensics: Spotting Raw Table Dumps',
    description: 'Investigate bulk Power BI dataset exports, Excel Analyze pulls, and XMLA reads in Purview logs to uncover raw enterprise table extraction.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Power BI ExportDataset forensics',
    mitreId: 'T1530',
    relatedRules: ['AV-010', 'AV-005'],
    readTime: '7 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'Bulk extraction from Power BI semantic models bypasses standard visual PDF exports via ExportData, ExportArtifact, AnalyzeInExcel, or XMLA endpoint queries. Audit PowerBI dataset and artifact export operations in Purview UAL alongside Build permission changes and gateway query spikes to detect full underlying table dumping.',
    intro: [
      'Visual charts expose summaries, whereas semantic models (datasets) house normalized raw tables with customer records, pricing tiers, and transaction logs. Pulling directly from the dataset turns Power BI into an easy corporate data-dump conduit.',
      'Because different client paths emit distinct operation names—ExportData, ExportArtifact, AnalyzeInExcel, or ReadData—hunters must sweep the full dataset export family rather than a single event string.'
    ],
    deepDive: [
      'Users holding Build permission on a semantic model can connect Excel pivot tables or XMLA-compatible tools directly over HTTPS. Auditing DatasetId reads from unusual IP addresses or automated service principals identifies programmatic extraction early.'
    ],
    scenario: [
      'During a SIEM review, analysts spotted 14 AnalyzeInExcel and ExportArtifact events hitting the Customer_360 semantic model for crm.ops@contoso-demo.invalid from 192.0.2.199. Pairing Purview PowerBI exports with Entra SignInLogs traced the activity to an unmanaged laptop exporting raw contacts.'
    ],
    fieldTable: [
      ['Operation', 'ExportArtifact / ExportData / AnalyzeInExcel', 'Bulk dataset queries bypassing PDF exports'],
      ['DatasetId / ArtifactId', 'Semantic model GUID accessed', 'Identifies PII, finance, or ERP datasets'],
      ['DatasetName', 'Human-readable model name', 'Prioritizes restricted business data domains'],
      ['ClientIP', 'Requesting workstation or tool IP', 'Unmanaged host or unexpected cloud ASN'],
      ['UserId', 'Identity executing the export query', 'Unexpected role or recent Build grant'],
      ['RequestId', 'Power BI correlation token', 'Joins gateway logs or capacity metrics']
    ],
    comparisonTitle: 'Semantic Model Bulk Extraction Paths',
    comparisonHeaders: ['Path', 'Row Scale', 'Primary Audit Signal'],
    comparisonRows: [
      ['Visual Export to CSV/Excel', 'Tens of thousands of rows', 'ExportArtifact / ExportTile / ExportData'],
      ['Analyze in Excel (Live)', 'Large PivotTable extracts', 'AnalyzeInExcel + DatasetId'],
      ['XMLA Endpoint Queries', 'Full table scans via DAX/SQL', 'Dataset read / Premium capacity logs']
    ],
    jsonTitle: 'Representative Dataset Export AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-12T13:44:02Z",\n  "Operation": "ExportArtifact",\n  "Workload": "PowerBI",\n  "UserId": "crm.ops@contoso-demo.invalid",\n  "ClientIP": "192.0.2.199",\n  "DatasetId": "00000000-0000-4000-8000-000000000512",\n  "DatasetName": "Customer_360_Master",\n  "ExportedArtifactExportType": "CSV",\n  "IsSuccess": true\n}',
    jsonWalkthrough: [
      'Check ExportedArtifactExportType for CSV or XLSX paired with high-sensitivity DatasetName values.',
      'Combine DatasetId with workspace Build permission reviews to understand why raw access existed.'
    ],
    commandTitle: 'KQL Hunt Across Dataset Export Operations',
    commandSample: 'OfficeActivity\n| where TimeGenerated > ago(14d) and Workload == "PowerBI"\n| where Operation in ("ExportArtifact", "ExportData", "ExportDataset", "AnalyzeInExcel")\n| summarize Actions=count(), Models=dcount(OfficeObjectId) by UserId, Operation, ClientIP\n| where Actions >= 5',
    commandOutputTitle: 'Sample Dataset Export Output',
    commandOutputSample: 'UserId                         Operation       ClientIP       Actions  Models\n-----------------------------  --------------  -------------  -------  ------\ncrm.ops@contoso-demo.invalid   ExportArtifact  192.0.2.199    14       3',
    triageSteps: [
      'Sweep Purview UAL for all dataset-level export and Excel connection operations.',
      'Cross-reference flagged DatasetId models against sensitivity labels and row-level security settings.',
      'Check Entra SignInLogs for unmanaged device states or unusual user-agents from the same ClientIP.',
      'Revoke unnecessary Build permissions and restrict XMLA read-only/read-write endpoints to approved groups.'
    ],
    verificationChecklist: [
      'Confirm Row-Level Security (RLS) accurately scopes non-admin users on sensitive semantic models.',
      'Verify Excel Analyze and CSV export tenant settings enforce group-based least privilege.',
      'Confirm premium XMLA endpoint access is monitored via Azure Log Analytics integration.'
    ],
    pitfalls: [
      'Relying only on ExportReport searches completely misses raw CSV, Excel live connections, and XMLA semantic model reads.'
    ],
    faqs: [
      { q: 'What permission lets users connect Excel to a Power BI dataset?', a: 'Build permission on the semantic model allows Analyze in Excel and direct dataset querying.' },
      { q: 'Does Purview UAL log every DAX query over XMLA?', a: 'Granular query text requires Log Analytics integration with Power BI workspaces or Capacity Metrics; UAL covers control and export events.' },
      { q: 'How do I limit raw table dumps?', a: 'Restrict CSV/Excel export, Build permissions, and XMLA endpoints while enforcing sensitivity labels and RLS.' }
    ]
  },
  {
    slug: 'power-bi-publishtoweb-exposure-hunting',
    layoutVariant: 'reference',
    seoTitle: 'Power BI PublishToWeb Exposure Hunting',
    title: 'Power BI PublishToWeb Exposure: Auditing Public Embed Codes & Links',
    description: 'Find public Power BI Publish to Web links using CreateEmbedCode and UpdateAdminFeatureSwitch logs in Purview UAL to prevent anonymous data leaks.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Power BI PublishToWeb exposure',
    mitreId: 'T1567',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'Power BI Publish to Web creates unauthenticated public URLs indexable by search engines and accessible to anyone online without Entra sign-in. Hunt CreateEmbedCode and UpdateAdminFeatureSwitch events in Purview UAL and regularly enumerate active embed codes in the Power BI Admin Portal to eliminate accidental or deliberate public exposure.',
    intro: [
      'Publish to Web was built for public open-data journalism, never internal business reporting. Yet when tenant settings allow self-service embed-code creation, a single click turns a confidential dashboard into a globally accessible web page.',
      'Because anonymous viewers never authenticate, Microsoft Entra SignInLogs record zero events when outsiders scrape the exposed report.'
    ],
    deepDive: [
      'Even after admins disable new embed code creation, legacy codes created months earlier stay live until explicitly deleted in the Admin Portal. Continuous auditing of both CreateEmbedCode and tenant-setting drift prevents silent re-enablement.'
    ],
    scenario: [
      'During an external attack-surface check, analysts saw a Power BI tenant-setting change enabling Publish to Web for a broad group. Searching Purview UAL surfaced UpdateAdminFeatureSwitch followed by two CreateEmbedCode entries created by marketing.lead@contoso-demo.invalid from 198.51.100.145, exposing lead spreadsheets publicly.'
    ],
    fieldTable: [
      ['Operation', 'CreateEmbedCode / DeleteEmbedCode / UpdateAdminFeatureSwitch', 'Any new CreateEmbedCode in enterprise tenants'],
      ['ReportName / ArtifactName', 'Report exposed publicly', 'Internal sales, HR, or partner data exposed'],
      ['WorkSpaceName', 'Hosting workspace', 'Non-public business workspace with embed code'],
      ['DistributionMethod', 'Embed or public link classification', 'Indicates anonymous Publish to Web route'],
      ['UserId', 'Creator or admin modifying tenant switch', 'Verify against approved web-comms owners'],
      ['IsSuccess', 'Outcome of embed code creation', 'True means live public URL exists']
    ],
    comparisonTitle: 'Power BI External Access Mechanisms',
    comparisonHeaders: ['Mechanism', 'Authentication Required?', 'Risk Profile'],
    comparisonRows: [
      ['Publish to Web (Embed Code)', 'None (public internet)', 'Critical data leak; search-engine indexable'],
      ['Entra B2B Guest Sharing', 'Yes (guest account + MFA/CA)', 'Controlled and revocable'],
      ['Power BI Embedded (App Owns Data)', 'App-managed auth + RLS', 'Enterprise-grade when engineered securely']
    ],
    jsonTitle: 'Representative CreateEmbedCode AuditData Record',
    jsonSample: '{\n  "CreationTime": "2026-12-13T10:21:18Z",\n  "Operation": "CreateEmbedCode",\n  "Workload": "PowerBI",\n  "UserId": "marketing.lead@contoso-demo.invalid",\n  "ClientIP": "198.51.100.145",\n  "WorkSpaceName": "Regional Campaigns",\n  "ReportName": "Partner_Pipeline_2026",\n  "IsSuccess": true\n}',
    jsonWalkthrough: [
      'Any CreateEmbedCode entry outside a dedicated public-relations workspace requires immediate validation and deletion if confidential.',
      'Pair with UpdateAdminFeatureSwitch logs to confirm who permitted public embed code creation.'
    ],
    commandTitle: 'Export Power BI Public Embed & Switch Changes',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) -Operations CreateEmbedCode,DeleteEmbedCode,UpdateAdminFeatureSwitch -ResultSize 5000 | Export-Csv .\\PBI_Public_UAL.csv -NoTypeInformation',
    commandOutputTitle: 'Sample Export Preview',
    commandOutputSample: 'CreationTime          UserId                               Operation        ReportName\n--------------------  -----------------------------------  ---------------  ---------------------\n2026-12-13T10:21:18Z  marketing.lead@contoso-demo.invalid  CreateEmbedCode  Partner_Pipeline_2026',
    triageSteps: [
      'Search Purview UAL for CreateEmbedCode and UpdateAdminFeatureSwitch over the last 90 days.',
      'Open Power BI Admin Portal > Embed codes to review all historical public links still active.',
      'Delete unapproved embed codes immediately and assess whether sensitive PII was exposed.',
      'Restrict Publish to Web tenant setting to allow only existing codes or a locked admin approval group.'
    ],
    verificationChecklist: [
      'Confirm zero unintended embed codes remain listed under Admin Portal > Embed codes.',
      'Verify Power BI tenant setting blocks new public code creation for general staff.',
      'Check if leaked reports were cached or shared externally before deletion.'
    ],
    pitfalls: [
      'Assuming disabling Publish to Web removes existing public links—older embed codes remain live until manually deleted.'
    ],
    faqs: [
      { q: 'Can Publish to Web links bypass Conditional Access?', a: 'Yes, public embed codes require zero authentication and bypass MFA and Conditional Access entirely.' },
      { q: 'How quickly does deleting an embed code stop public access?', a: 'Access is invalidated rapidly, though cached browser copies or screenshots already taken remain outside tenant control.' },
      { q: 'Does Microsoft Purview log anonymous views of public reports?', a: 'No, anonymous external viewers generate no identifiable Entra sign-in or per-user audit rows.' }
    ]
  },
  {
    slug: 'power-bi-sharedashboard-external-audit',
    layoutVariant: 'playbook',
    seoTitle: 'Power BI ShareDashboard External Leaks',
    title: 'Power BI ShareDashboard Audits: Tracking External & Over-Broad Report Shares',
    description: 'Audit Power BI ShareDashboard and ShareReport events in Purview UAL to uncover external recipients, unintended link shares, and stale B2B access.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Power BI ShareDashboard audit',
    mitreId: 'T1567',
    relatedRules: ['AV-010'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'ShareDashboard and ShareReport records in Microsoft Purview Unified Audit Logs capture who granted report visibility, to which target email or group, and whether sharing reached external domains. Auditing RecipientEmailAddresses and SharingAction detects unauthorized B2B disclosures early and mirrors SharePoint external-sharing hunts across your enterprise Power BI estate.',
    intro: [
      'Even when Publish to Web is blocked, analysts can share dashboards directly with external guest domains or broad internal distribution lists with a single dialog box.',
      'Over time, direct share grants accumulate outside formal workspace memberships, creating hidden access paths that persist after projects wrap up.'
    ],
    deepDive: [
      'In AuditData, inspect ShareDashboard and ShareReport entries for RecipientEmailAddresses outside your tenant domain and DistributionMethod flags showing reshare permissions. Correlating shares against AV-010 SharePoint checks unifies external disclosure reporting.'
    ],
    scenario: [
      'A compromised business analyst account, biz.analyst@contoso-demo.invalid, shared three quarterly revenue dashboards with an external personal email domain from 203.0.113.155. Auditing Purview PowerBI ShareDashboard rows inside AuditVane highlighted the external RecipientEmailAddresses immediately for revocation.'
    ],
    fieldTable: [
      ['Operation', 'ShareDashboard / ShareReport', 'Direct grant outside workspace RBAC'],
      ['ArtifactName / DashboardName', 'Shared dashboard or report title', 'Restricted finance, HR, or roadmap asset'],
      ['RecipientEmailAddresses', 'Email(s) receiving direct share access', 'Contains consumer or unfamiliar external domain'],
      ['SharingAction', 'Action type (Share, Reshare, Revoke)', 'Reshare allowed enables onward forwarding'],
      ['WorkSpaceName', 'Source workspace container', 'Executive or Confidential workspace'],
      ['ClientIP', 'IP executing the share operation', 'Unrecognized ASN or suspect Entra session']
    ],
    comparisonTitle: 'Direct Share vs Workspace Membership',
    comparisonHeaders: ['Grant Type', 'Governance Ease', 'Audit Event'],
    comparisonRows: [
      ['Workspace Role Assignment', 'High (RBAC group lifecycle)', 'UpdateWorkspaceAccess / AddGroupMembers'],
      ['Direct Dashboard Share', 'Low (ad-hoc per item)', 'ShareDashboard / ShareReport'],
      ['Org-Wide App Distribution', 'Medium (controlled audience)', 'PublishApp / UpdateApp']
    ],
    jsonTitle: 'Sample ShareDashboard External Grant Event',
    jsonSample: '{\n  "CreationTime": "2026-12-13T17:09:28Z",\n  "Operation": "ShareDashboard",\n  "Workload": "PowerBI",\n  "UserId": "biz.analyst@contoso-demo.invalid",\n  "ClientIP": "203.0.113.155",\n  "WorkSpaceName": "North America Sales",\n  "DashboardName": "Q4_Account_Pipeline",\n  "SharingAction": "Share",\n  "RecipientEmailAddresses": ["external.drop@example.invalid"]\n}',
    jsonWalkthrough: [
      'Checking RecipientEmailAddresses for domains outside your accepted Microsoft 365 domains catches direct external leaks.',
      'Confirm whether recipients already exist as B2B guests or received a new invitation.'
    ],
    commandTitle: 'KQL Hunt for External Power BI Dashboard Shares',
    commandSample: 'OfficeActivity\n| where TimeGenerated > ago(30d) and Workload == "PowerBI"\n| where Operation in ("ShareDashboard", "ShareReport")\n| where RawEventData !has "contoso-demo.invalid" or RawEventData has "example.invalid"\n| project TimeGenerated, UserId, Operation, ClientIP, OfficeObjectId',
    commandOutputTitle: 'Sample External Share Hit',
    commandOutputSample: 'TimeGenerated         UserId                              Operation       ClientIP\n--------------------  ----------------------------------  --------------  --------------\n2026-12-13T17:09:28Z  biz.analyst@contoso-demo.invalid    ShareDashboard  203.0.113.155',
    triageSteps: [
      'Filter Purview PowerBI UAL exports for ShareDashboard and ShareReport.',
      'Extract RecipientEmailAddresses and flag any external or consumer email domains.',
      'Check Entra AuditLogs to see if guest invitations were sent concurrently.',
      'Revoke unintended direct shares and confirm whether reshare rights propagated access.'
    ],
    verificationChecklist: [
      'Confirm external recipient access has been revoked inside Power BI Manage Permissions.',
      'Verify Power BI tenant settings restrict external guest sharing to approved security groups.',
      'Document any guest sign-ins against the shared report using Entra SignInLogs.'
    ],
    pitfalls: [
      'Removing a user from a workspace does not revoke direct ShareDashboard grants—always inspect item-level permissions separately.'
    ],
    faqs: [
      { q: 'Does Power BI allow disabling external guest sharing?', a: 'Yes, disable Share content with external users in Power BI Admin Portal or limit it to approved groups.' },
      { q: 'Can recipients reshare dashboards?', a: 'Only if the sender grants reshare permissions; disable allow-reshare where strict control is required.' },
      { q: 'Does ShareDashboard appear under AV-010?', a: 'AuditVane surfaces external-sharing patterns conceptually aligned with AV-010; review PowerBI workload rows directly as well.' }
    ]
  },
  {
    slug: 'power-bi-workspace-access-escalation',
    layoutVariant: 'walkthrough',
    seoTitle: 'Power BI Workspace Access Escalation',
    title: 'Power BI Workspace Access Escalation: Auditing Role & Member Changes',
    description: 'Detect Power BI workspace privilege escalation via UpdateWorkspaceAccess and AddGroupMembers logs to spot unauthorized Admin and Member promotions.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Power BI workspace access escalation',
    mitreId: 'T1098',
    relatedRules: ['AV-011', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Promoting an account from Viewer to Admin, Member, or Contributor inside a Power BI workspace unlocks PBIX downloads, dataset edits, and broad resharing. Track UpdateWorkspaceAccess, UpdateGroupAccess, and AddGroupMembers events in Purview UAL to spot unexpected privilege escalation before bulk report extraction occurs.',
    intro: [
      'Power BI enforces data access primarily through four workspace roles: Admin, Member, Contributor, and Viewer. A compromised Contributor can modify semantic models or download PBIX files, while a rogue Admin can delete the workspace or add external accounts.',
      'Auditing workspace role transitions mirrors Entra ID role escalation tracking (AV-011) specifically for your BI tier.'
    ],
    deepDive: [
      'Because Power BI also honors Microsoft 365 Group memberships linked to workspaces, watch both direct PowerBI operations and Entra AuditLogs group-addition events so indirect escalations never slip past detection.'
    ],
    scenario: [
      'A compromised BI lead account, bi.owner@contoso-demo.invalid, elevated contractor.bi@contoso-demo.invalid from Viewer to Admin on the Executive Finance workspace at 20:04 UTC from 198.51.100.202. Ten minutes later, DownloadReport events fired—proving why correlating workspace access escalation with downloads matters.'
    ],
    fieldTable: [
      ['Operation', 'UpdateWorkspaceAccess / UpdateGroupAccess / AddGroupMembers', 'Role upgrade outside IT change window'],
      ['WorkSpaceName', 'Target workspace experiencing access change', 'Executive, Payroll, or Board workspace'],
      ['RoleName / AccessRight', 'Granted role (Admin, Member, Contributor, Viewer)', 'Jump from Viewer to Admin or Member'],
      ['TargetUserOrGroup', 'Identity or group receiving rights', 'Guest user, contractor, or broad group'],
      ['UserId', 'Actor performing the role change', 'Differs from normal workspace owner or IP'],
      ['ClientIP', 'Source IP submitting permission edit', 'Anomalous ASN or foreign session']
    ],
    comparisonTitle: 'Power BI Workspace Role Blast Radius',
    comparisonHeaders: ['Role', 'Key Capabilities', 'Security Risk'],
    comparisonRows: [
      ['Viewer', 'Consume reports only', 'Lowest; cannot edit or download PBIX'],
      ['Contributor', 'Publish, edit, download PBIX', 'High risk of model tampering or theft'],
      ['Member / Admin', 'Manage permissions, apps, delete workspace', 'Critical escalation and sabotage risk']
    ],
    jsonTitle: 'Sample Workspace Access Escalation Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-14T20:04:19Z",\n  "Operation": "UpdateGroupAccess",\n  "Workload": "PowerBI",\n  "UserId": "bi.owner@contoso-demo.invalid",\n  "ClientIP": "198.51.100.202",\n  "WorkSpaceName": "Executive Finance",\n  "TargetUserOrGroup": "contractor.bi@contoso-demo.invalid",\n  "AccessRight": "Admin"\n}',
    jsonWalkthrough: [
      'AccessRight set to Admin immediately grants full deletion and sharing powers inside Executive Finance.',
      'Check downstream events by TargetUserOrGroup after CreationTime to verify what they accessed or exported.'
    ],
    commandTitle: 'Export Power BI Workspace Permission Changes',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-30) -EndDate (Get-Date) -Operations UpdateGroupAccess,AddGroupMembers,UpdateWorkspaceAccess -ResultSize 5000 | Export-Csv .\\PBI_Access_UAL.csv -NoTypeInformation',
    commandOutputTitle: 'Sample Escalation Output',
    commandOutputSample: 'CreationTime          UserId                          Operation          WorkSpaceName\n--------------------  ------------------------------  -----------------  -----------------\n2026-12-14T20:04:19Z  bi.owner@contoso-demo.invalid   UpdateGroupAccess  Executive Finance',
    triageSteps: [
      'Export PowerBI workspace access change operations from Purview UAL.',
      'Flag any elevation to Admin, Member, or Contributor targeting restricted workspaces.',
      'Correlate TargetUserOrGroup activity across ExportReport, DownloadReport, and ShareDashboard.',
      'Revert unauthorized role upgrades and audit Microsoft 365 Group memberships in Entra ID.'
    ],
    verificationChecklist: [
      'Confirm no unauthorized guests or personal accounts hold workspace Admin or Member rights.',
      'Verify Entra AuditLogs show no unexpected additions to linked security groups.',
      'Ensure production workspaces require formal approval for elevated roles.'
    ],
    pitfalls: [
      'Watching only PowerBI direct access events misses users elevated indirectly through Entra security groups attached to the workspace.'
    ],
    faqs: [
      { q: 'Does Power BI Admin role bypass workspace permissions?', a: 'Yes, Fabric/Power BI Administrators can inspect and manage workspaces across the tenant, making that Entra role critical to monitor.' },
      { q: 'What is the safest role for executives consuming dashboards?', a: 'Assign Viewer or distribute curated Power BI Apps rather than granting Contributor or Member access.' },
      { q: 'Can contractors receive workspace Admin?', a: 'Restrict Admin assignments strictly to verified internal owners and exclude guest accounts via governance reviews.' }
    ]
  },
  {
    slug: 'microsoft-forms-phishing-audit-logs',
    layoutVariant: 'hunting',
    seoTitle: 'Microsoft Forms Phishing Lure Detection',
    title: 'Microsoft Forms Phishing Audits: Detecting Legitimate-Domain Lure Forms',
    description: 'Hunt Microsoft Forms abuse in Purview UAL using CreateForm, EditForm, and CreateResponse records to catch credential lures on trusted Microsoft URLs.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Microsoft Forms phishing logs',
    mitreId: 'T1566',
    relatedRules: ['AV-006', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Attackers abuse compromised Microsoft 365 accounts to host credential-harvesting or invoice lures on legitimate forms.office.com URLs that bypass email URL reputation checks. Hunt MicrosoftForms CreateForm, EditForm, and CreateResponse operations in Purview UAL to uncover rogue forms, pinpoint distribution spikes, and scope employees who submitted entries.',
    intro: [
      'Secure email gateways inherently trust Microsoft domains, making Microsoft Forms a recurring host for internal phishing and MFA-fatigue lures. Once a single employee account is hijacked, an attacker creates a spoofed IT survey in under two minutes.',
      'Purview Unified Audit Logs capture both the creator’s lifecycle actions and response events, allowing rapid scoping without guessing who fell victim.'
    ],
    deepDive: [
      'High-signal detections combine suspicious form titles (MFA, Payroll, Password, Mailbox Upgrade) with CreateForm events originating from unusual Entra sign-in locations. Checking CreateResponse timestamps afterward quickly isolates respondents who need immediate credential resets.'
    ],
    scenario: [
      'Employees reported an internal IT password-expiry survey linking to forms.office.com. Querying Purview MicrosoftForms logs uncovered CreateForm by intern.desk@contoso-demo.invalid from 192.0.2.210, followed by 11 CreateResponse entries before admins disabled external/internal access and reset the respondents’ sessions.'
    ],
    fieldTable: [
      ['Operation', 'CreateForm, EditForm, UpdateForm, CreateResponse', 'CreateForm followed quickly by high CreateResponse'],
      ['FormName', 'Title of the created form', 'Contains Password, Payroll, MFA, or Urgent IT'],
      ['FormId', 'Unique identifier for scoping responses', 'Joins creator events with CreateResponse rows'],
      ['UserId', 'Creator or responding account UPN', 'Distinguishes attacker from submitting victims'],
      ['ClientIPAddress', 'Source IP of form edit or response', 'External proxy IP on creator signals compromise'],
      ['SourceApp', 'App surface (Web, Teams, Outlook)', 'Tracks where the form was built or embedded']
    ],
    comparisonTitle: 'Microsoft Forms Abuse vs Benign Usage',
    comparisonHeaders: ['Indicator', 'Normal Survey', 'Phishing Lure Indicator'],
    comparisonRows: [
      ['Creator Session IP', 'Known corporate/remote ASN', 'Matches AiTM or high-risk Entra sign-in'],
      ['Form Title / Content', 'Event RSVP, training feedback', 'Password reset, payroll bank update, MFA'],
      ['Lifecycle Pattern', 'Created during work hours, long run', 'Rapid create, email blast, then DeleteForm']
    ],
    jsonTitle: 'Sample Microsoft Forms CreateForm AuditData Record',
    jsonSample: '{\n  "CreationTime": "2026-12-14T12:18:04Z",\n  "Operation": "CreateForm",\n  "Workload": "MicrosoftForms",\n  "UserId": "intern.desk@contoso-demo.invalid",\n  "ClientIPAddress": "192.0.2.210",\n  "FormId": "00000000-0000-4000-8000-000000000601",\n  "FormName": "Mandatory Mailbox Security Update",\n  "SourceApp": "FormsWeb"\n}',
    jsonWalkthrough: [
      'FormId ties the creation event directly to downstream CreateResponse records to enumerate every affected employee.',
      'Even if the attacker later deletes the form, Purview preserves the creation and response trail.'
    ],
    commandTitle: 'KQL Hunt for Suspicious Forms Lures',
    commandSample: 'OfficeActivity\n| where TimeGenerated > ago(14d) and Workload == "MicrosoftForms"\n| where Operation in ("CreateForm", "EditForm", "CreateResponse")\n| where RawEventData has_any ("password", "payroll", "mfa", "verify", "mailbox")\n| project TimeGenerated, UserId, Operation, ClientIP, OfficeObjectId',
    commandOutputTitle: 'Sample Forms Hit',
    commandOutputSample: 'TimeGenerated         UserId                              Operation   ClientIP\n--------------------  ----------------------------------  ----------  ------------\n2026-12-14T12:18:04Z  intern.desk@contoso-demo.invalid    CreateForm  192.0.2.210',
    triageSteps: [
      'Export MicrosoftForms operations from Purview UAL around reported lure timestamps.',
      'Isolate FormId values created from anomalous IPs or matching credential-lure keywords.',
      'Query CreateResponse rows for that FormId to build the exact victim remediation list.',
      'Disable the creator account, remove the malicious form in Microsoft 365 Admin Center, and trigger Defender phishing reports.'
    ],
    verificationChecklist: [
      'Confirm every employee with a CreateResponse event had passwords reset and sessions revoked.',
      'Verify Defender for Office 365 automated phishing detection blocked forwarded emails containing the FormId.',
      'Confirm Microsoft Forms phishing protection remains enabled in Admin Center.'
    ],
    pitfalls: [
      'Allowlisting all forms.office.com links inside mail filters prevents analysts from spotting internal hijacked tenant lures.'
    ],
    faqs: [
      { q: 'Does Microsoft Forms automatically detect password fields?', a: 'Built-in phishing checks block obvious password-collection templates, though attackers rephrase fields to evade heuristics.' },
      { q: 'Can admins disable Forms for specific compromised users?', a: 'Yes, revoke the Microsoft Forms license plan or disable the user’s account immediately.' },
      { q: 'Are anonymous responses attributed to UserId?', a: 'Anonymous respondents lack corporate UPNs; correlate outbound mail sends and Defender click logs to scope victims.' }
    ]
  },
  {
    slug: 'microsoft-dataverse-audit-log-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Dataverse Audit Log Forensics Guide',
    title: 'Dataverse Audit Log Forensics: Tracking Table Reads, Changes & Impersonation',
    description: 'Analyze Microsoft Dataverse audit tables for field-level updates, unauthorized reads, CallingUserId impersonation, and audit-disable tampering.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Dataverse audit log forensics',
    mitreId: 'T1213',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '8 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Microsoft Dataverse keeps its own field-level audit store separate from Purview UAL, recording Create, Update, Delete, Read, and UserAccessAudit events per environment table. Defenders should inspect CallingUserId for service-account impersonation, monitor IsAuditEnabled toggles for log tampering, and export environment audits before retention limits purge older evidence.',
    intro: [
      'Power Apps, Dynamics 365, and Copilot Studio all persist core business data—customer contacts, case tickets, bot configurations, and workflow definitions—inside Microsoft Dataverse tables. Yet many SOC teams collect only Purview UAL and remain blind inside Dataverse.',
      'Enabling Dataverse auditing at the environment, table, and column layers produces granular before/after diffs unavailable in standard Unified Audit Logs.'
    ],
    deepDive: [
      'Two critical fields stand out in Dataverse forensics: CallingUserId exposes when an app or service principal acted on behalf of another UserId, while environment-level audit-setting modifications mirror Set-AdminAuditLogConfig tampering (AV-012) by silencing record history prior to exfiltration.'
    ],
    scenario: [
      'An administrator spotted unauthorized bank-detail edits inside a Dynamics finance table. Reviewing Purview alone showed nothing, so responders queried the Dataverse audit table and discovered Update entries carrying CallingUserId belonging to a service principal operating from 203.0.113.178, exposing a misused app registration.'
    ],
    fieldTable: [
      ['Action', 'Create, Update, Delete, Read, UserAccessAudit', 'Bulk Read or unexpected Delete spikes'],
      ['ObjectTypeCode / EntityName', 'Dataverse table touched (contact, bot, workflow)', 'Targets sensitive business or config tables'],
      ['AttributeMask / ChangeData', 'Modified column IDs plus before/after values', 'Reveals altered banking, email, or role fields'],
      ['UserId', 'Effective identity attributed to the operation', 'Matches escalated or compromised account'],
      ['CallingUserId', 'Actual caller when impersonation occurs', 'Differs from UserId (app/service principal abuse)'],
      ['CreatedOn', 'UTC timestamp inside Dataverse audit store', 'Aligns edits against Entra sign-in timeline']
    ],
    comparisonTitle: 'Purview UAL vs Dataverse Native Auditing',
    comparisonHeaders: ['Capability', 'Purview UAL', 'Dataverse Audit Table'],
    comparisonRows: [
      ['Field Before/After Diffs', 'Limited metadata only', 'Full column-level change history'],
      ['Impersonation Tracking', 'Partial app context', 'Explicit UserId vs CallingUserId'],
      ['Retention Control', 'Purview license tiers', 'Per-environment capacity & retention policy']
    ],
    jsonTitle: 'Sample Dataverse Audit Record Structure',
    jsonSample: '{\n  "createdon": "2026-12-15T11:32:18Z",\n  "action": "Update",\n  "objecttypecode": "vendor_bank_account",\n  "userid": "ap.manager@contoso-demo.invalid",\n  "callinguserid": "svc.integration@contoso-demo.invalid",\n  "changeddata": {\n    "routing_status": { "old": "Verified", "new": "PendingOverride" }\n  }\n}',
    jsonWalkthrough: [
      'The mismatch between userid and callinguserid proves the integration account impersonated ap.manager.',
      'Preserving changeddata snapshots enables fast integrity recovery without restoring full backups.'
    ],
    commandTitle: 'Check Dataverse Environment Audit Records via PowerShell',
    commandSample: 'Get-AdminPowerAppEnvironment | Select-Object DisplayName, EnvironmentName, EnvironmentType',
    commandOutputTitle: 'Sample Environment Scope Output',
    commandOutputSample: 'DisplayName       EnvironmentName                       EnvironmentType\n----------------  ------------------------------------  ---------------\nFinance-Prod      00000000-0000-4000-8000-000000000020  Production',
    triageSteps: [
      'Confirm Dataverse environment auditing and Read auditing are enabled across Production environments.',
      'Export relevant Dataverse audit rows via Power Platform Admin Center or Dataverse Web API.',
      'Inspect CallingUserId mismatches and bulk Read counts per table.',
      'Verify IsAuditEnabled was never toggled off around the incident window.'
    ],
    verificationChecklist: [
      'Confirm sensitive custom tables explicitly have auditing toggled on (not just environment root).',
      'Verify audit retention policy covers at least 90–365 days based on compliance needs.',
      'Cross-reference suspicious CallingUserId identities with Entra App registrations.'
    ],
    pitfalls: [
      'Turning on environment auditing alone does not automatically audit custom tables or Read operations—each table and Read toggle must be explicitly enabled.'
    ],
    faqs: [
      { q: 'Does Dataverse automatically stream into Purview UAL?', a: 'Certain Dynamics 365 and Power Platform events sync to Purview, while full column-level diffs remain inside the environment Dataverse audit store.' },
      { q: 'Why does audit log clearing matter in Dataverse?', a: 'Admins can delete older audit log partitions to save storage; restrict Audit Summary deletion permissions tightly.' },
      { q: 'Can attackers tamper with CallingUserId?', a: 'Dataverse records the authenticated caller server-side, making mismatches reliable impersonation evidence.' }
    ]
  },
  {
    slug: 'power-platform-dlp-policy-tampering',
    layoutVariant: 'playbook',
    seoTitle: 'Power Platform DLP Policy Tampering',
    title: 'Power Platform DLP Policy Tampering: Detecting Connector Guardrail Drift',
    description: 'Monitor CreateDlpPolicy, UpdateDlpPolicy, and DeleteDlpPolicy in Purview logs to detect attackers relaxing connector blocks before data exfiltration.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Power Platform DLP tampering',
    mitreId: 'T1562',
    relatedRules: ['AV-012', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Power Platform DLP policies prevent cloud flows and apps from mixing business connectors like Office 365 or SharePoint with blocked destinations like HTTP or personal cloud storage. Detecting UpdateDlpPolicy, DeleteDlpPolicy, or scope exclusions in Purview UAL catches adversaries weakening guardrails moments before deploying exfiltration automations.',
    intro: [
      'When tenant admins properly classify connectors into Business, Non-Business, and Blocked groups, low-code exfiltration stops cold. A compromised Power Platform Administrator therefore targets the DLP policy itself before launching flows.',
      'Because disabling or excluding a single environment from tenant DLP takes seconds and affects zero email policies, monitoring DLP policy tampering is a high-signal control-plane defense.'
    ],
    deepDive: [
      'Pay special attention to three silent bypasses: moving HTTP or Gmail connectors from Blocked into Business, switching a tenant-wide policy to exclude the Default environment, or deleting an enforcing policy during maintenance windows.'
    ],
    scenario: [
      'During an after-hours intrusion, compromised admin admin.pp@contoso-demo.invalid authenticated from 198.51.100.240 and executed UpdateDlpPolicy to exempt one Sandbox environment, then built a flow copying SharePoint files externally. Catching UpdateDlpPolicy first revealed the entire preparation step.'
    ],
    fieldTable: [
      ['Operation', 'CreateDlpPolicy, UpdateDlpPolicy, DeleteDlpPolicy', 'Any unexpected delete or off-hours update'],
      ['PolicyName', 'Display name of the modified DLP policy', 'Matches primary tenant-wide guardrail policy'],
      ['EnvironmentScope', 'Included vs excluded environments', 'New environment added to exclusion list'],
      ['ConnectorGroup', 'Business, Non-Business, or Blocked bucket', 'HTTP, SMTP, or consumer drive promoted to Business'],
      ['UserId', 'Admin executing the policy change', 'Verify against change ticket and PIM elevation'],
      ['ClientIPAddress', 'Source IP submitting policy change', 'Unapproved ASN or non-PAW workstation']
    ],
    comparisonTitle: 'Power Platform DLP Tampering Techniques',
    comparisonHeaders: ['Modification', 'Impact', 'Detection Priority'],
    comparisonRows: [
      ['DeleteDlpPolicy', 'Removes all connector barriers in scope', 'Critical immediate alert'],
      ['Exclude Environment', 'Creates an unmonitored sandbox gap', 'High; correlate CreateFlow immediately'],
      ['Reclassify Blocked Connector', 'Permits exfil inside existing policy name', 'High; compare policy JSON snapshots']
    ],
    jsonTitle: 'Representative UpdateDlpPolicy AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-15T23:08:12Z",\n  "Operation": "UpdateDlpPolicy",\n  "Workload": "PowerPlatform",\n  "UserId": "admin.pp@contoso-demo.invalid",\n  "ClientIPAddress": "198.51.100.240",\n  "PolicyName": "Tenant-Baseline-DLP",\n  "ChangeSummary": "Excluded environment 00000000-0000-4000-8000-000000000030"\n}',
    jsonWalkthrough: [
      'Notice the policy itself remains active and named Tenant-Baseline-DLP while carving out a single unprotected environment.',
      'Immediately inspect CreateFlow and CreateConnection logs inside that newly excluded environment.'
    ],
    commandTitle: 'Snapshot Current Power Platform DLP Policies',
    commandSample: 'Get-DlpPolicy | Select-Object DisplayName, PolicyName, EnvironmentType, CreatedTime, LastModifiedTime | Export-Csv .\\DLP_Baseline.csv -NoTypeInformation',
    commandOutputTitle: 'Sample DLP Policy Inventory',
    commandOutputSample: 'DisplayName           EnvironmentType   LastModifiedTime\n--------------------  ----------------  --------------------\nTenant-Baseline-DLP   AllEnvironments   2026-12-15T23:08:12Z',
    triageSteps: [
      'Alert immediately on every CreateDlpPolicy, UpdateDlpPolicy, and DeleteDlpPolicy event.',
      'Diff current Get-DlpPolicy JSON against the last approved baseline snapshot.',
      'Audit all flows and connections built inside any excluded environment during the exposure window.',
      'Restore baseline DLP policy settings and review Power Platform Admin role eligibility.'
    ],
    verificationChecklist: [
      'Confirm no unapproved environments sit excluded from tenant-wide DLP.',
      'Verify HTTP, consumer cloud storage, and personal email connectors remain blocked.',
      'Confirm the editing admin held valid PIM justification and ticket approval.'
    ],
    pitfalls: [
      'Monitoring only policy deletion misses subtle environment exclusions or connector reclassification inside active policy names.'
    ],
    faqs: [
      { q: 'Does Power Platform DLP stop already-running flows?', a: 'When tightened, non-compliant flows are typically suspended on enforcement evaluation, preventing ongoing data transfers.' },
      { q: 'Who can modify tenant-wide DLP policies?', a: 'Only Global Administrators and Power Platform Administrators can edit tenant-level DLP policies.' },
      { q: 'Should HTTP endpoint filtering be backed up too?', a: 'Yes, export full policy JSON regularly so endpoint rule edits are diffable during IR.' }
    ]
  },
  {
    slug: 'power-platform-environment-admin-audit',
    layoutVariant: 'reference',
    seoTitle: 'Power Platform Environment Admin Audits',
    title: 'Power Platform Environment Admin Audits: Tracking New & Reset Environments',
    description: 'Audit CreateEnvironment, DeleteEnvironment, ResetEnvironment, and admin role grants in Power Platform logs to prevent shadow environments and sabotage.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Power Platform environment audit',
    mitreId: 'T1485',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'Power Platform environment admin logs record CreateEnvironment, CopyEnvironment, ResetEnvironment, DeleteEnvironment, and admin role assignments inside Microsoft Purview. Monitoring these high-impact control-plane actions stops attackers from spinning up shadow Trial environments outside DLP scopes, cloning production Dataverse data for extraction, or wiping critical business environments.',
    intro: [
      'Every Power Platform environment acts as a self-contained security boundary holding its own apps, flows, Dataverse database, and admin role roster. Creating or resetting an environment therefore carries major governance and availability impact.',
      'Tracking environment-level lifecycle events keeps both destructive insider sabotage and quiet environment-cloning exfiltration visible to SOC teams.'
    ],
    deepDive: [
      'CopyEnvironment is particularly sensitive: cloning a Production environment duplicates entire Dataverse tables into a Sandbox environment where weaker access controls or laxer DLP rules may apply.'
    ],
    scenario: [
      'An administrator reviewing overnight logs spotted a CopyEnvironment call issued by sys.admin@contoso-demo.invalid from 203.0.113.214 duplicating Finance-Prod into a new Sandbox environment named Temp-Migration. Stopping the operation prevented sensitive vendor data from landing under relaxed test permissions.'
    ],
    fieldTable: [
      ['Operation', 'CreateEnvironment, CopyEnvironment, ResetEnvironment, DeleteEnvironment', 'Unapproved clone, wipe, or new Trial creation'],
      ['EnvironmentId', 'Target environment GUID', 'Links follow-on app and flow logs'],
      ['EnvironmentType', 'Production, Sandbox, Developer, Trial', 'Production copied to Sandbox/Developer'],
      ['UserId', 'Identity executing the environment operation', 'Must match authorized platform admin'],
      ['ClientIPAddress', 'Source IP of the admin request', 'Flag non-PAW or unusual external IP'],
      ['TargetRole', 'Assigned role (System Administrator)', 'Unexpected admin added inside environment']
    ],
    comparisonTitle: 'High-Impact Environment Operations',
    comparisonHeaders: ['Operation', 'Primary Threat', 'Containment Action'],
    comparisonRows: [
      ['CopyEnvironment', 'Duplicating prod data into lower-security env', 'Freeze target env and review copy scope'],
      ['CreateEnvironment', 'Spinning up shadow/unscoped workspace', 'Apply tenant DLP and restrict creator setting'],
      ['Reset / DeleteEnvironment', 'Destructive sabotage erasing apps/data', 'Escalate IR immediately; verify backups']
    ],
    jsonTitle: 'Sample CopyEnvironment AuditData Entry',
    jsonSample: '{\n  "CreationTime": "2026-12-16T04:12:55Z",\n  "Operation": "CopyEnvironment",\n  "Workload": "PowerPlatform",\n  "UserId": "sys.admin@contoso-demo.invalid",\n  "ClientIPAddress": "203.0.113.214",\n  "SourceEnvironment": "Finance-Prod",\n  "TargetEnvironment": "Temp-Migration",\n  "EnvironmentType": "Sandbox"\n}',
    jsonWalkthrough: [
      'CopyEnvironment replicates production records unless explicitly restricted to schema-only customizations.',
      'Check if TargetEnvironment inherits tenant-wide DLP or falls into an exception gap.'
    ],
    commandTitle: 'Audit Power Platform Environments & Types',
    commandSample: 'Get-AdminPowerAppEnvironment | Select-Object DisplayName, EnvironmentName, EnvironmentType, CreatedTime, CreatedBy',
    commandOutputTitle: 'Sample Environment List',
    commandOutputSample: 'DisplayName       EnvironmentType  CreatedTime\n----------------  ---------------  --------------------\nFinance-Prod      Production       2025-04-10T09:00:00Z\nTemp-Migration    Sandbox          2026-12-16T04:12:55Z',
    triageSteps: [
      'Export Power Platform environment lifecycle events from Purview UAL.',
      'Verify every CreateEnvironment, CopyEnvironment, ResetEnvironment, and DeleteEnvironment matches a change ticket.',
      'Confirm Production environment copies did not expose PII to non-prod testers.',
      'Restrict environment creation settings to Global/Power Platform Admins only.'
    ],
    verificationChecklist: [
      'Confirm Trial and Developer environment creation limits reflect corporate policy.',
      'Verify newly created environments automatically receive baseline DLP enforcement.',
      'Confirm System Administrator role additions are tied to approved requests.'
    ],
    pitfalls: [
      'Leaving self-service environment creation open lets standard users spawn Developer or Trial environments outside manual governance spreadsheets.'
    ],
    faqs: [
      { q: 'Can admins block standard users from creating environments?', a: 'Yes, disable Create environments in Power Platform Admin Center tenant settings for non-admin users.' },
      { q: 'Does deleting an environment wipe Dataverse data?', a: 'Yes, deleted environments enter a brief recovery window before permanent purge.' },
      { q: 'Do tenant-wide DLP policies automatically cover new environments?', a: 'Policies scoped to AllEnvironments cover new environments immediately unless explicitly excluded.' }
    ]
  },
  {
    slug: 'microsoft-sway-phishing-audit-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'Microsoft Sway Phishing Hosting Audits',
    title: 'Microsoft Sway Phishing Audits: Detecting Abused sway.cloud.microsoft Decks',
    description: 'Hunt phishing lures hosted on Microsoft Sway using SwayCreated, SwayShared, and SwayViewed Purview audit records to scope compromised accounts and clicks.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Microsoft Sway phishing logs',
    mitreId: 'T1566',
    relatedRules: ['AV-006', 'AV-001'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'Attackers abuse compromised employee accounts to publish credential-harvesting decks on trusted sway.cloud.microsoft URLs that pass email gateway reputation filters. Audit SwayCreated, SwayEdited, SwayShared, and SwayViewed events in Purview UAL to uncover malicious presentations, identify anonymous sharing links, and enumerate internal users who viewed the lure.',
    intro: [
      'Microsoft Sway allows clean mobile-friendly web decks hosted directly on Microsoft infrastructure—an ideal landing page for fake PDF-preview prompts redirecting targets to external phishing pages.',
      'Because defenders focus heavily on SharePoint links and email attachments, Sway lures frequently survive longer unless explicitly queried in Purview Unified Audit Logs.'
    ],
    deepDive: [
      'Inspecting SwayShared events quickly flags LinkType set to Anyone/Anonymous, while pairing SwayCreated timestamps with Entra SignInLogs separates legitimate marketing decks from hijacked employee sessions.'
    ],
    scenario: [
      'A user reported an internal invoice deck redirecting to an external sign-in form. Exporting Sway audit operations into AuditVane revealed SwayCreated and anonymous SwayShared by sales.rep@contoso-demo.invalid from 198.51.100.19, followed by 14 SwayViewed records across finance staff—allowing fast targeted outreach.'
    ],
    fieldTable: [
      ['Operation', 'SwayCreated, SwayEdited, SwayShared, SwayViewed', 'Created and anonymously shared in minutes'],
      ['SwayId', 'Unique identifier for the Sway presentation', 'Pivot key joining creation and viewer records'],
      ['SwayTitle', 'Title displayed to recipients', 'Mimics Invoice, HR Notice, or Shared Document'],
      ['LinkType', 'Sharing visibility (Organization, Anyone)', 'Anyone link maximizes external lure reach'],
      ['UserId', 'Creator or internal viewer UPN', 'Scopes compromised account vs exposed readers'],
      ['ClientIPAddress', 'IP creating or editing the deck', 'External proxy IP indicates account takeover']
    ],
    comparisonTitle: 'Microsoft Sway Security Signals',
    comparisonHeaders: ['Signal', 'Benign Marketing Deck', 'Phishing Hosting Indicator'],
    comparisonRows: [
      ['Creator Profile', 'Comms / HR during work hours', 'Hijacked account on foreign/proxy IP'],
      ['Link Sharing', 'Internal org or planned launch', 'Immediate anonymous external share'],
      ['Content Pattern', 'Rich newsletter / slides', 'Single button linking to external login page']
    ],
    jsonTitle: 'Sample SwayShared AuditData Payload',
    jsonSample: '{\n  "CreationTime": "2026-12-16T15:40:12Z",\n  "Operation": "SwayShared",\n  "Workload": "Sway",\n  "UserId": "sales.rep@contoso-demo.invalid",\n  "ClientIPAddress": "198.51.100.19",\n  "SwayId": "00000000-0000-4000-8000-000000000701",\n  "SwayTitle": "Updated Invoice Remittance Notice",\n  "LinkType": "Anyone"\n}',
    jsonWalkthrough: [
      'Use SwayId to search SwayViewed rows and build the precise employee notification list.',
      'Check concurrent outbound mail logs from UserId to trace how widely the Sway link spread.'
    ],
    commandTitle: 'Export Sway Activity From Purview UAL',
    commandSample: 'Search-UnifiedAuditLog -StartDate (Get-Date).AddDays(-14) -EndDate (Get-Date) -Operations SwayCreated,SwayEdited,SwayShared,SwayViewed -ResultSize 5000 | Export-Csv .\\Sway_UAL.csv -NoTypeInformation',
    commandOutputTitle: 'Sample Sway Export Output',
    commandOutputSample: 'CreationTime          UserId                            Operation   SwayTitle\n--------------------  --------------------------------  ----------  ---------------------------------\n2026-12-16T15:40:12Z  sales.rep@contoso-demo.invalid    SwayShared  Updated Invoice Remittance Notice',
    triageSteps: [
      'Search Purview UAL for SwayCreated, SwayShared, and SwayViewed events.',
      'Correlate creator ClientIPAddress with Entra SignInLogs and AV-006 risk flags.',
      'Disable external sharing or delete the malicious Sway deck inside the affected account.',
      'Notify every user appearing in SwayViewed and check proxy logs for clicks out to external phishing hosts.'
    ],
    verificationChecklist: [
      'Confirm malicious Sway URL no longer resolves externally.',
      'Verify outbound phishing emails carrying the SwayId were purged from mailboxes.',
      'Confirm Microsoft 365 Admin Center Sway external-sharing policy matches risk tolerance.'
    ],
    pitfalls: [
      'Allowing Microsoft Sway external sharing for all employees when no business unit uses it enlarges your phishing-abuse surface unnecessarily.'
    ],
    faqs: [
      { q: 'Can admins disable Sway external sharing tenant-wide?', a: 'Yes, configure Sway external sharing controls in Microsoft 365 Admin Center > Org settings.' },
      { q: 'Does SwayViewed capture anonymous external victims?', a: 'No, Purview reliably identifies authenticated internal viewers; external click counts require separate monitoring.' },
      { q: 'Why do attackers prefer Sway over PDF attachments?', a: 'Hosted Sway links bypass attachment sandboxes and carry valid Microsoft domain reputation.' }
    ]
  },
  {
    slug: 'microsoft-graph-activity-logs-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'MicrosoftGraphActivityLogs API Hunting',
    title: 'MicrosoftGraphActivityLogs Hunting: Tracing Silent API Recon & Data Access',
    description: 'Hunt MicrosoftGraphActivityLogs in Entra ID Log Analytics by pivoting on RequestUri, AppId, UserAgent, and SignInActivityId for covert API collection.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'MicrosoftGraphActivityLogs hunting',
    mitreId: 'T1530',
    relatedRules: ['AV-003', 'AV-005', 'AV-007'],
    readTime: '8 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'MicrosoftGraphActivityLogs records every HTTP request reaching Microsoft Graph—including GET, POST, PATCH, and DELETE calls against mail, files, users, and directory roles—complete with RequestUri, AppId, IPAddress, UserAgent, Scopes, and SignInActivityId. Unlike Purview UAL, it exposes low-level API reconnaissance and OAuth app abuse invisible to standard mailbox searches.',
    intro: [
      'Modern cloud intrusions increasingly operate entirely over Microsoft Graph instead of interactive Outlook or SharePoint browsers. Automated scripts call Graph endpoints using stolen tokens or illicit OAuth service principals, pulling directory inventories and emails quietly.',
      'Diagnostic export of MicrosoftGraphActivityLogs into Azure Log Analytics gives defenders request-level HTTP visibility that joins directly onto Entra SignInLogs.'
    ],
    deepDive: [
      'SignInActivityId acts as the golden join key linking individual Graph HTTP calls back to the originating authentication event, conditional access result, and MFA claim. Pairing ResponseStatusCode 200 spikes with programmatic UserAgent strings (AV-003) rapidly separates authorized enterprise syncs from automated scraping.'
    ],
    scenario: [
      'After detecting an unfamiliar OAuth grant flagged by AV-005, responders queried MicrosoftGraphActivityLogs and uncovered 4,200 HTTP GET requests over 12 minutes from 203.0.113.88 hitting /users, /groups, and /messages endpoints with a scripted UserAgent. Joining SignInActivityId traced every request to a single stolen token.'
    ],
    fieldTable: [
      ['RequestMethod / RequestUri', 'HTTP verb and Graph endpoint path called', 'Burst GET calls to /users, /messages, or /drive'],
      ['ResponseStatusCode', 'HTTP verdict (200, 403, 429)', 'High 200 volume or 403 enumeration sweeps'],
      ['AppId / ServicePrincipalId', 'Client application identity issuing the call', 'Matches unfamiliar OAuth app (AV-005)'],
      ['UserId', 'Delegated user context if present', 'Blank indicates app-only permission flow'],
      ['UserAgent', 'HTTP client signature on the Graph call', 'Scripted libraries matching AV-003 heuristics'],
      ['SignInActivityId', 'Join key back to Entra SignInLogs', 'Links API burst directly to compromised session']
    ],
    comparisonTitle: 'Purview UAL vs MicrosoftGraphActivityLogs',
    comparisonHeaders: ['Attribute', 'Purview UAL', 'MicrosoftGraphActivityLogs'],
    comparisonRows: [
      ['Granularity', 'Workload semantic operations', 'Raw HTTP method + exact Graph URI'],
      ['Directory Read Recon', 'Minimal visibility', 'Captures /users, /groups, /roleAssignments GETs'],
      ['Storage & Cost', 'Included in M365 auditing', 'Entra Diagnostic Settings -> Log Analytics']
    ],
    jsonTitle: 'Representative MicrosoftGraphActivityLogs Event',
    jsonSample: '{\n  "TimeGenerated": "2026-12-17T08:52:19Z",\n  "RequestMethod": "GET",\n  "RequestUri": "https://graph.microsoft.com/v1.0/users?$select=displayName,mail,jobTitle",\n  "ResponseStatusCode": 200,\n  "UserId": "00000000-0000-4000-8000-000000000801",\n  "AppId": "00000000-0000-4000-8000-000000000811",\n  "IPAddress": "203.0.113.88",\n  "UserAgent": "python-requests/2.32",\n  "SignInActivityId": "00000000-0000-4000-8000-000000000899",\n  "Scopes": "User.Read.All Mail.Read"\n}',
    jsonWalkthrough: [
      'Notice Scopes confirms the delegated permissions actually held by the token during the request.',
      'Join SignInActivityId with SigninLogs.UniqueTokenIdentifier or CorrelationId to retrieve full MFA and ASN context.'
    ],
    commandTitle: 'KQL Hunt for High-Volume Programmatic Graph API Calls',
    commandSample: 'MicrosoftGraphActivityLogs\n| where TimeGenerated > ago(7d)\n| where ResponseStatusCode == 200\n| where UserAgent has_any ("python", "curl", "go-http", "axios", "powershell")\n| summarize Calls=count(), Endpoints=dcount(RequestUri) by AppId, UserId, IPAddress, UserAgent\n| where Calls > 50',
    commandOutputTitle: 'Sample Graph API Hunting Output',
    commandOutputSample: 'AppId                                 IPAddress     UserAgent             Calls  Endpoints\n------------------------------------  ------------  --------------------  -----  ---------\n00000000-0000-4000-8000-000000000811  203.0.113.88  python-requests/2.32  4200   18',
    triageSteps: [
      'Verify Entra ID Diagnostic Settings stream MicrosoftGraphActivityLogs to Log Analytics.',
      'Filter high-volume 200 responses paired with scripted UserAgent strings or unexpected AppId GUIDs.',
      'Inspect RequestUri paths to distinguish directory recon from mailbox or SharePoint data reads.',
      'Join SignInActivityId back to SigninLogs and revoke the compromised app grant or user session.'
    ],
    verificationChecklist: [
      'Confirm log volume cost controls and retention cover at least 90 days for IR hunts.',
      'Verify any flagged AppId is validated against approved enterprise integrations.',
      'Check 403 responses from the same IP to identify failed privilege-escalation probes.'
    ],
    pitfalls: [
      'MicrosoftGraphActivityLogs is not enabled by default—if Diagnostic Settings were never configured, historical Graph HTTP calls are unrecoverable.'
    ],
    faqs: [
      { q: 'Does AuditVane parse Graph Activity JSON exports?', a: 'Yes, drop Entra JSON exports locally to inspect keys without uploading sensitive URI paths or tokens.' },
      { q: 'Can MicrosoftGraphActivityLogs detect app-only service principals?', a: 'Yes, app-only requests populate AppId and ServicePrincipalId while leaving UserId blank.' },
      { q: 'Are OData query parameters recorded in RequestUri?', a: 'Yes, RequestUri often captures $select, $filter, and $search strings revealing targeted attacker keywords.' }
    ]
  }
];

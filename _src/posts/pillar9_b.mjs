export const PILLAR_9_B = [
  {
    slug: 'intune-compliance-policy-tampering-logs',
    layoutVariant: 'playbook',
    seoTitle: 'Intune DeviceCompliancePolicy Tampering',
    title: 'Intune DeviceCompliancePolicy Tampering: Auditing Weakened Security Rules',
    description: 'Detect Intune DeviceCompliancePolicy edits in IntuneAuditLogs to catch weakened BitLocker, firewall, OS version, or Conditional Access compliance checks.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Intune compliance policy tampering',
    mitreId: 'T1562',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '7 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'Intune DeviceCompliancePolicy edits dictate whether endpoints satisfy Conditional Access Require compliant device checks. Audit Patch and Assign DeviceCompliancePolicy records inside IntuneAuditLogs to detect attackers weakening BitLocker, Defender, firewall, or minimum OS rules so unmanaged or compromised machines silently retain Microsoft 365 access.',
    intro: [
      'Conditional Access policies frequently trust Intune compliance flags as the final gate protecting Exchange, SharePoint, and admin portals. Weakening a compliance policy instantly widens access across every targeted device without touching Entra sign-in rules directly.',
      'Monitoring IntuneAuditLogs exported to Log Analytics—or via Graph deviceManagement/auditEvents—exposes policy drift before rogue endpoints slip inside.'
    ],
    deepDive: [
      'Focus specifically on Patch DeviceCompliancePolicy events whose ModifiedProperties flip security booleans such as bitLockerEnabled, firewallEnabled, or requireHealthyDeviceReport from true to false, plus Assign events replacing strict baselines with empty or permissive groups.'
    ],
    scenario: [
      'During an identity audit, a defender reviewed IntuneAuditLogs and spotted Patch DeviceCompliancePolicy executed by endpoint.admin@contoso-demo.invalid from 198.51.100.12 disabling OS version enforcement and BitLocker checks on the Corporate-Windows baseline. Checking Entra SignInLogs traced the edit to an anomalous admin session.'
    ],
    fieldTable: [
      ['OperationName', 'Patch / Create / Assign DeviceCompliancePolicy', 'Off-hours edit to production compliance policy'],
      ['Actor / Identity', 'UPN or AppId initiating the Intune change', 'Unexpected admin account or unapproved script'],
      ['Result', 'Success or Failure outcome', 'Success indicates live policy drift in effect'],
      ['Properties / ModifiedProperties', 'OldValue and NewValue diffs per setting', 'Security requirement toggled from True to False'],
      ['Resources', 'Target policy GUID and display name', 'Matches baseline linked to Conditional Access'],
      ['ComponentName', 'Intune service area (DeviceCompliancePolicy)', 'Filters compliance changes from noise']
    ],
    comparisonTitle: 'Compliance Policy Tampering Risks',
    comparisonHeaders: ['Change Pattern', 'Access Impact', 'Triage Urgency'],
    comparisonRows: [
      ['Disable BitLocker / Firewall', 'Compromised devices stay marked Compliant', 'Critical immediate rollback'],
      ['Add Exclusion Group', 'Exempts target machines from checks', 'High; audit excluded devices'],
      ['Extend Grace Period', 'Delays non-compliant block enforcement', 'High; review affected endpoints']
    ],
    jsonTitle: 'Representative IntuneAuditLogs Compliance Edit',
    jsonSample: '{\n  "TimeGenerated": "2026-12-06T22:14:09Z",\n  "OperationName": "Patch DeviceCompliancePolicy",\n  "ComponentName": "DeviceCompliancePolicy",\n  "Result": "Success",\n  "Identity": "endpoint.admin@contoso-demo.invalid",\n  "Properties": {\n    "PolicyName": "Corporate-Windows-Baseline",\n    "BitLockerRequired": { "OldValue": "true", "NewValue": "false" }\n  }\n}',
    jsonWalkthrough: [
      'Comparing OldValue and NewValue makes policy relaxation obvious without pulling separate snapshots.',
      'Cross-reference Identity against Entra SignInLogs around TimeGenerated to confirm whether an admin session was hijacked.'
    ],
    commandTitle: 'KQL Hunt for Weakened Compliance Policies',
    commandSample: 'IntuneAuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName has "DeviceCompliancePolicy"\n| where Properties has_any ("false", "NotConfigured", "Exclude")\n| project TimeGenerated, OperationName, Identity, Result, Properties',
    commandOutputTitle: 'Sample Intune Audit Output',
    commandOutputSample: 'TimeGenerated         OperationName                  Identity                             Result\n--------------------  -----------------------------  -----------------------------------  -------\n2026-12-06T22:14:09Z  Patch DeviceCompliancePolicy   endpoint.admin@contoso-demo.invalid  Success',
    triageSteps: [
      'Export IntuneAuditLogs for DeviceCompliancePolicy modifications over the incident window.',
      'Inspect OldValue/NewValue diffs for relaxed encryption, firewall, or Defender requirements.',
      'Check policy assignment changes to verify no exclusion group bypassed Conditional Access.',
      'Restore baseline settings and review recent sign-ins by newly compliant devices.'
    ],
    verificationChecklist: [
      'Confirm Intune Diagnostic Settings actively stream IntuneAuditLogs into Log Analytics.',
      'Verify Conditional Access policies still reference intact baseline compliance states.',
      'Confirm endpoint.admin PIM activation and sign-in IP matched an approved change window.'
    ],
    pitfalls: [
      'IntuneAuditLogs does not populate the requester IP address directly in every record—correlate Identity and timestamps against Entra SignInLogs.'
    ],
    faqs: [
      { q: 'Where are Intune compliance edits logged?', a: 'They appear in Intune Audit Logs inside the Intune portal, Graph deviceManagement/auditEvents, and Log Analytics IntuneAuditLogs.' },
      { q: 'Do weakened compliance policies affect existing tokens immediately?', a: 'Devices re-evaluate compliance on check-in, updating Conditional Access eligibility within minutes to hours.' },
      { q: 'Who can modify compliance policies?', a: 'Intune Administrators, Global Administrators, or custom RBAC roles holding Device Compliance Policy permissions.' }
    ]
  },
  {
    slug: 'intune-delete-compliance-policy-audit',
    layoutVariant: 'hunting',
    seoTitle: 'Intune Delete Compliance Policy Hunting',
    title: 'Intune Delete Compliance Policy Audits: Stopping CA Gate Destruction',
    description: 'Hunt Delete DeviceCompliancePolicy events in IntuneAuditLogs to catch sudden removal of endpoint posture checks and protect Conditional Access gates.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Intune delete compliance policy',
    mitreId: 'T1562',
    relatedRules: ['AV-012', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'Deleting an Intune DeviceCompliancePolicy immediately removes endpoint posture enforcement from assigned devices, risking either widespread staff lockouts or silent Conditional Access gaps when paired with permissive tenant default settings. Monitor Delete DeviceCompliancePolicy events inside IntuneAuditLogs continuously to catch destructive sabotage, misconfigurations, or defense-evasion cleanup early.',
    intro: [
      'Whereas patching a policy subtly lowers one requirement, deleting a production compliance policy wipes out an entire baseline instantly. Depending on Intune’s default mark-devices-with-no-compliance-policy setting, deletion either locks out staff or falsely treats unmanaged endpoints as compliant.',
      'Alerting on every compliance policy deletion keeps both disruptive insider actions and stealth security bypasses immediately visible.'
    ],
    deepDive: [
      'Always inspect the tenant-wide compliance setting Mark devices with no compliance policy assigned as: if set to Compliant, deleting a single policy opens a silent access bypass for every device dropped from coverage.'
    ],
    scenario: [
      'After an incident hit a helpdesk admin account, helpdesk.lead@contoso-demo.invalid, SOC reviewers caught a Delete DeviceCompliancePolicy event targeting Windows-Finance-Strict. Because the tenant default was inadvertently set to Compliant, checking IntuneAuditLogs stopped 140 laptops from losing posture verification.'
    ],
    fieldTable: [
      ['OperationName', 'Delete DeviceCompliancePolicy', 'Rare in production; alert on every hit'],
      ['Identity', 'Admin or app executing deletion', 'Validate against approved lifecycle ticket'],
      ['Resources', 'Deleted policy GUID and display name', 'Identifies impacted user/device population'],
      ['Result', 'Success confirms policy removal', 'Immediately check tenant fallback setting'],
      ['TimeGenerated', 'UTC deletion timestamp', 'Marks start of compliance coverage gap'],
      ['Tenant Fallback Setting', 'Compliant vs Not compliant default', 'Compliant turns deletion into full CA bypass']
    ],
    comparisonTitle: 'Impact of Deleting Compliance Policy by Fallback Mode',
    comparisonHeaders: ['Tenant Fallback Mode', 'Immediate Effect', 'Security Exposure'],
    comparisonRows: [
      ['Mark as Compliant', 'Devices keep M365 access unchecked', 'Critical defense-evasion bypass'],
      ['Mark as Not Compliant', 'Devices fail Conditional Access checks', 'High availability outage / DoS risk'],
      ['Group Unlinked First', 'Policy stays intact while targets drop', 'Silent posture drift without delete alert']
    ],
    jsonTitle: 'Sample Delete DeviceCompliancePolicy Audit Entry',
    jsonSample: '{\n  "TimeGenerated": "2026-12-07T01:47:30Z",\n  "OperationName": "Delete DeviceCompliancePolicy",\n  "ComponentName": "DeviceCompliancePolicy",\n  "Result": "Success",\n  "Identity": "helpdesk.lead@contoso-demo.invalid",\n  "Resources": [{ "DisplayName": "Windows-Finance-Strict", "ResourceId": "00000000-0000-4000-8000-000000001002" }]\n}',
    jsonWalkthrough: [
      'Deleting a policy gives no undo button inside the portal, making exported JSON backups essential for rapid recreation.',
      'Pair this event with Entra SignInLogs filtering for Conditional Access Device Compliance checks around TimeGenerated.'
    ],
    commandTitle: 'KQL Alert Rule for Compliance Policy Deletions',
    commandSample: 'IntuneAuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName == "Delete DeviceCompliancePolicy"\n| project TimeGenerated, Identity, Result, Resources',
    commandOutputTitle: 'Sample Deletion Alert Row',
    commandOutputSample: 'TimeGenerated         Identity                              Result   Resources\n--------------------  ------------------------------------  -------  ----------------------\n2026-12-07T01:47:30Z  helpdesk.lead@contoso-demo.invalid    Success  Windows-Finance-Strict',
    triageSteps: [
      'Verify whether the deleted policy had an approved decommissioning change ticket.',
      'Check Intune tenant Compliance policy settings to confirm devices without policies default to Not compliant.',
      'Recreate the deleted baseline from Intune-as-Code or Graph backup JSON and reassign groups.',
      'Revoke sessions for Identity if deletion was unauthorized and review RBAC scope assignments.'
    ],
    verificationChecklist: [
      'Confirm fallback setting Mark devices with no compliance policy assigned is set to Not compliant.',
      'Verify automated backups store Intune policy JSON outside the Intune portal.',
      'Confirm custom RBAC roles exclude unnecessary Delete rights.'
    ],
    pitfalls: [
      'Forgetting to check the tenant-wide fallback compliance setting can hide how severely a deleted policy weakened Conditional Access.'
    ],
    faqs: [
      { q: 'Can deleted Intune compliance policies be restored natively?', a: 'No, Intune lacks a recycle bin for deleted policies; keep version-controlled Graph exports for fast recovery.' },
      { q: 'Does Purview UAL log Intune policy deletions?', a: 'Primary authority lives in IntuneAuditLogs (Log Analytics) and Graph deviceManagement/auditEvents.' },
      { q: 'How can teams prevent accidental deletion?', a: 'Apply least-privilege custom Intune RBAC roles and require PIM approval for Intune Administrator.' }
    ]
  },
  {
    slug: 'intune-device-configuration-audit-logs',
    layoutVariant: 'reference',
    seoTitle: 'Intune DeviceConfiguration Push Audits',
    title: 'Intune DeviceConfiguration Push Audits: Detecting Fleet Policy Drift',
    description: 'Audit Create, Patch, and Assign DeviceConfiguration events in IntuneAuditLogs to detect malicious Defender exclusions, proxy rules, or root cert pushes.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Intune DeviceConfiguration audit',
    mitreId: 'T1562',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'Intune DeviceConfiguration profiles push OS-level settings—including Microsoft Defender exclusions, firewall states, proxies, VPNs, and trusted root certificates—across thousands of managed devices. Auditing Create, Patch, and Assign DeviceConfiguration operations inside IntuneAuditLogs catches fleet-wide tampering before endpoint sensors go blind or traffic is hijacked.',
    intro: [
      'A compromised Intune Administrator session holds enterprise-wide configuration reach comparable to Group Policy Domain Admin in Active Directory. One altered configuration profile can silently add antivirus exclusions or push an attacker-controlled proxy across every laptop.',
      'Routine inspection of DeviceConfiguration audit events protects endpoint integrity at scale.'
    ],
    deepDive: [
      'Settings Catalog profiles and OMA-URI custom profiles warrant heightened scrutiny because opaque configuration keys can alter security baselines without displaying obvious legacy template names in simple summary dashboards.'
    ],
    scenario: [
      'During a red-team review, analysts detected a Patch DeviceConfiguration change adding broad temp-folder Defender exclusions to the Workstation-AV profile via sec.ops@contoso-demo.invalid. Checking Entra SignInLogs traced the request to an unapproved session from 192.0.2.61.'
    ],
    fieldTable: [
      ['OperationName', 'Create / Patch / Assign DeviceConfiguration', 'Unexpected profile targeting All Devices'],
      ['ComponentName', 'DeviceConfiguration / SettingsCatalog', 'Groups OS policy mutations cleanly'],
      ['Identity', 'Admin UPN or Graph AppId', 'Verify against authorized endpoint engineers'],
      ['Resources', 'Profile name and GUID', 'Flags custom OMA-URI or Defender profiles'],
      ['Properties', 'Changed setting definitions and values', 'New exclusion path, proxy, or root CA cert'],
      ['Result', 'Success or Failure status', 'Success triggers rollout on next device sync']
    ],
    comparisonTitle: 'High-Risk DeviceConfiguration Settings',
    comparisonHeaders: ['Setting Area', 'Abuse Outcome', 'Detection Clue'],
    comparisonRows: [
      ['Defender Antivirus Exclusions', 'Blinds malware scanning fleet-wide', 'Added wildcard path or process exclusions'],
      ['Trusted Root Certificates', 'Enables HTTPS interception', 'New custom root cert profile assigned'],
      ['Proxy / Firewall Rules', 'Redirects traffic or opens inbound ports', 'Unapproved proxy host or disabled firewall']
    ],
    jsonTitle: 'Sample DeviceConfiguration Modification Event',
    jsonSample: '{\n  "TimeGenerated": "2026-12-07T19:20:41Z",\n  "OperationName": "Patch DeviceConfiguration",\n  "ComponentName": "DeviceConfiguration",\n  "Result": "Success",\n  "Identity": "sec.ops@contoso-demo.invalid",\n  "Resources": [{ "DisplayName": "Workstation-Defender-Exclusions", "ResourceId": "00000000-0000-4000-8000-000000001015" }],\n  "Properties": { "SettingChange": "ExcludedPaths updated" }\n}',
    jsonWalkthrough: [
      'Notice high-risk profiles require fetching full JSON from Microsoft Graph to see every appended exclusion string.',
      'Check target group assignments to confirm whether changes hit pilot rings or the entire fleet.'
    ],
    commandTitle: 'KQL Hunt for Broad DeviceConfiguration Changes',
    commandSample: 'IntuneAuditLogs\n| where TimeGenerated > ago(14d)\n| where ComponentName in ("DeviceConfiguration", "DeviceManagementConfigurationPolicy")\n| project TimeGenerated, OperationName, Identity, Result, Resources, Properties',
    commandOutputTitle: 'Sample Configuration Audit Rows',
    commandOutputSample: 'TimeGenerated         OperationName              Identity                       Result\n--------------------  -------------------------  -----------------------------  -------\n2026-12-07T19:20:41Z  Patch DeviceConfiguration  sec.ops@contoso-demo.invalid   Success',
    triageSteps: [
      'Pull recent DeviceConfiguration and Settings Catalog audit entries from Log Analytics.',
      'Identify newly added Defender exclusions, firewall changes, proxy entries, or root certificates.',
      'Query Graph configurationPolicies to export full current setting JSON as evidence.',
      'Revert unauthorized edits and force device sync so endpoints recover clean baselines.'
    ],
    verificationChecklist: [
      'Confirm no unapproved trusted root certificates were deployed to endpoint stores.',
      'Verify Defender exclusion lists contain only formally approved application paths.',
      'Confirm change approval existed for any All Devices assignment.'
    ],
    pitfalls: [
      'Monitoring only legacy DeviceConfiguration omits modern Settings Catalog policies (DeviceManagementConfigurationPolicy).'
    ],
    faqs: [
      { q: 'How fast does a malicious Intune policy hit endpoints?', a: 'Windows devices typically check in roughly every 8 hours, though remote Sync actions accelerate rollout to minutes.' },
      { q: 'Should custom OMA-URI profiles trigger heightened alerts?', a: 'Yes, OMA-URI changes can modify undocumented registry and CSP paths across the fleet.' },
      { q: 'Can multi-admin approval protect Intune policies?', a: 'Enable Intune Multi-Admin Approval for supported sensitive profiles and scripts to require dual control.' }
    ]
  },
  {
    slug: 'intune-devicemanagementscript-abuse-hunt',
    layoutVariant: 'walkthrough',
    seoTitle: 'Intune DeviceManagementScript Abuse',
    title: 'Intune DeviceManagementScript Abuse: Hunting Fleet PowerShell Execution',
    description: 'Detect rogue Intune PowerShell scripts via Create and Assign DeviceManagementScript audit events and inspect payloads safely via Microsoft Graph.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Intune DeviceManagementScript abuse',
    mitreId: 'T1059',
    relatedRules: ['AV-011', 'AV-003'],
    readTime: '7 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'Intune DeviceManagementScript objects execute arbitrary PowerShell scripts silently as SYSTEM (or user context) across assigned Windows endpoints without touching traditional PsExec or RDP channels. Monitor Create, Patch, and Assign DeviceManagementScript events in IntuneAuditLogs and pull script bodies via Microsoft Graph for offline forensic review.',
    intro: [
      'From an attacker’s perspective, Intune’s scripting feature provides native, trusted remote execution signed and delivered over Microsoft cloud channels. Once a high-privilege Intune session is captured, uploading a platform script targets hundreds of endpoints simultaneously.',
      'Because IntuneAuditLogs records script lifecycle metadata rather than raw source code, responders pair audit alerts with Graph inspection to assess impact.'
    ],
    deepDive: [
      'Platform scripts run through the Intune Management Extension (IME) agent locally on Windows. Cross-checking IntuneAuditLogs script assignments with endpoint IME execution logs proves both deployment intent and which hosts actually executed the script.'
    ],
    scenario: [
      'An alert flagged a new DeviceManagementScript assigned to All Corporate Workstations at 03:22 UTC under admin.intune@contoso-demo.invalid. Fetching the script metadata via Graph before deleting it preserved the exact script logic for forensic analysis while revoking the compromised admin’s session.'
    ],
    fieldTable: [
      ['OperationName', 'Create / Patch / Assign DeviceManagementScript', 'Any unexpected script creation or mass assignment'],
      ['Identity', 'Admin UPN or AppId uploading script', 'Compare against approved engineering roster'],
      ['Resources', 'Script GUID and display name', 'Needed to pull script body via Graph API'],
      ['RunAsAccount', 'System vs User execution context', 'System grants full local endpoint privileges'],
      ['Result', 'Success confirms script queued in Intune', 'Triggers deployment on next IME check-in'],
      ['Target Group', 'Assigned Entra security group', 'Broad All Devices group maximizes blast radius']
    ],
    comparisonTitle: 'Intune Script Telemetry Coverage',
    comparisonHeaders: ['Source', 'Contains Script Body?', 'Forensic Purpose'],
    comparisonRows: [
      ['IntuneAuditLogs', 'No (metadata only)', 'Detects who uploaded/assigned & when'],
      ['Graph deviceManagementScripts', 'Yes (base64 content)', 'Preserves exact code for IR review'],
      ['Endpoint IME Logs / EDR', 'Partial execution trace', 'Confirms which hosts ran the script']
    ],
    jsonTitle: 'Sample DeviceManagementScript Audit Record',
    jsonSample: '{\n  "TimeGenerated": "2026-12-08T03:22:17Z",\n  "OperationName": "Create DeviceManagementScript",\n  "ComponentName": "DeviceManagementScript",\n  "Result": "Success",\n  "Identity": "admin.intune@contoso-demo.invalid",\n  "Resources": [{ "DisplayName": "Temp-Maintenance-Check", "ResourceId": "00000000-0000-4000-8000-000000001022" }]\n}',
    jsonWalkthrough: [
      'Preserve the script GUID immediately so responders can fetch scriptContent before an attacker deletes it.',
      'Correlate Identity with Entra SignInLogs and AV-003 programmatic client detections.'
    ],
    commandTitle: 'KQL Hunt for New Intune PowerShell Scripts',
    commandSample: 'IntuneAuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName has "DeviceManagementScript"\n| project TimeGenerated, OperationName, Identity, Result, Resources',
    commandOutputTitle: 'Sample Script Audit Output',
    commandOutputSample: 'TimeGenerated         OperationName                  Identity                             Result\n--------------------  -----------------------------  -----------------------------------  -------\n2026-12-08T03:22:17Z  Create DeviceManagementScript  admin.intune@contoso-demo.invalid    Success',
    triageSteps: [
      'Alert on all Create, Patch, and Assign DeviceManagementScript operations outside scheduled releases.',
      'Retrieve script metadata and content through Microsoft Graph prior to removal for evidence preservation.',
      'Check assigned Entra groups to enumerate every endpoint in deployment scope.',
      'Unassign the malicious script, inspect endpoint EDR telemetry for execution artifacts, and enable Multi-Admin Approval.'
    ],
    verificationChecklist: [
      'Confirm Intune Multi-Admin Approval is enforced on platform script creation and modification.',
      'Verify compromised admin credentials and sessions are fully revoked.',
      'Check endpoint IME execution logs to isolate machines requiring triage or rebuild.'
    ],
    pitfalls: [
      'Deleting an unapproved script straight from the Intune portal without exporting its contents destroys key evidence needed to scope endpoint remediation.'
    ],
    faqs: [
      { q: 'Does Intune log the full PowerShell script inside IntuneAuditLogs?', a: 'No, audit logs capture metadata only; retrieve script contents from Microsoft Graph before removing the object.' },
      { q: 'What protects Intune scripts from single-admin compromise?', a: 'Microsoft Intune Multi-Admin Approval requires a second authorized admin to approve script changes.' },
      { q: 'Do platform scripts execute on macOS/Linux too?', a: 'Yes, Intune supports shell scripts for macOS/Linux, which should be monitored alongside Windows scripts.' }
    ]
  },
  {
    slug: 'intune-remediation-script-abuse-hunting',
    layoutVariant: 'hunting',
    seoTitle: 'Intune Remediation Script Abuse Audits',
    title: 'Intune Remediation Scripts: Detecting Persistent DeviceHealthScript Abuse',
    description: 'Audit Create, Patch, and Assign DeviceHealthScript events in IntuneAuditLogs to stop recurring SYSTEM-level persistence disguised as health checks.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Intune remediation script abuse',
    mitreId: 'T1053',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'Intune Remediations (DeviceHealthScript) run scheduled pairs of detection and remediation PowerShell scripts—often hourly or daily as SYSTEM—across managed devices. Unlike one-shot platform scripts, a hijacked remediation re-executes indefinitely. Audit Create, Patch, Assign, and on-demand remediation triggers inside IntuneAuditLogs to eliminate recurring cloud-managed persistence.',
    intro: [
      'SOC teams watching DeviceManagementScript frequently overlook Intune Remediations (formerly Proactive Remediations), which carry identical execution privileges plus built-in recurring scheduling.',
      'An attacker editing an existing health check achieves stealthy persistence across the entire workstation fleet without leaving classic Windows scheduled task creations.'
    ],
    deepDive: [
      'Pay attention to both Patch DeviceHealthScript (modifying an approved check) and InitiateOnDemandProactiveRemediation (forcing immediate execution on selected devices outside standard check-in cadence).'
    ],
    scenario: [
      'Reviewing IntuneAuditLogs after a suspicious admin sign-in revealed Patch DeviceHealthScript targeting an old printer-cleanup check followed by InitiateOnDemandProactiveRemediation across 12 finance laptops. Catching the recurrence stopped persistent re-execution immediately.'
    ],
    fieldTable: [
      ['OperationName', 'Create/Patch/Assign DeviceHealthScript or InitiateOnDemand', 'Unexpected edit or forced on-demand run'],
      ['ComponentName', 'DeviceHealthScript', 'Separates remediations from one-time scripts'],
      ['Identity', 'Admin or app modifying the package', 'Check against approved endpoint automation'],
      ['Resources', 'Remediation package name & GUID', 'Key for retrieving detection/remediation scripts'],
      ['Schedule', 'Recurrence interval (hourly, daily)', 'Frequent schedule amplifies persistence impact'],
      ['Result', 'Success / Failure verdict', 'Success activates recurring fleet delivery']
    ],
    comparisonTitle: 'Platform Scripts vs Intune Remediations',
    comparisonHeaders: ['Feature', 'DeviceManagementScript', 'DeviceHealthScript (Remediation)'],
    comparisonRows: [
      ['Execution Cadence', 'Runs once (or on change)', 'Recurring hourly/daily schedule'],
      ['On-Demand Trigger', 'No native single-click rerun', 'Supports immediate on-demand run'],
      ['Persistence Risk', 'Low (single run)', 'High (self-healing recurring execution)']
    ],
    jsonTitle: 'Sample On-Demand Remediation Trigger Audit',
    jsonSample: '{\n  "TimeGenerated": "2026-12-08T14:55:02Z",\n  "OperationName": "InitiateOnDemandProactiveRemediation",\n  "ComponentName": "DeviceHealthScript",\n  "Result": "Success",\n  "Identity": "ops.endpoint@contoso-demo.invalid",\n  "Resources": [{ "DisplayName": "Printer-Cache-Health", "ResourceId": "00000000-0000-4000-8000-000000001031" }]\n}',
    jsonWalkthrough: [
      'On-demand runs bypass normal scheduling intervals and deserve rapid correlation with Identity sign-ins.',
      'Always retrieve both detectionScriptContent and remediationScriptContent via Graph before disabling.'
    ],
    commandTitle: 'KQL Hunt for DeviceHealthScript Edits & Triggers',
    commandSample: 'IntuneAuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName has_any ("DeviceHealthScript", "ProactiveRemediation")\n| project TimeGenerated, OperationName, Identity, Result, Resources',
    commandOutputTitle: 'Sample Remediation Hunt Output',
    commandOutputSample: 'TimeGenerated         OperationName                         Identity                           Result\n--------------------  ------------------------------------  ---------------------------------  -------\n2026-12-08T14:55:02Z  InitiateOnDemandProactiveRemediation  ops.endpoint@contoso-demo.invalid  Success',
    triageSteps: [
      'Query IntuneAuditLogs for DeviceHealthScript creation, edits, assignments, and on-demand triggers.',
      'Inspect both detection and remediation scripts via Microsoft Graph prior to deleting.',
      'Review targeted device groups and check EDR timelines for child processes spawned by IME.',
      'Remove malicious schedules and enforce peer review / Multi-Admin Approval.'
    ],
    verificationChecklist: [
      'Confirm no legacy health scripts remain modified compared to Git/CI baselines.',
      'Verify compromised admin roles and sessions were revoked.',
      'Confirm endpoint telemetry verifies no persistent modifications remain on target devices.'
    ],
    pitfalls: [
      'Inspecting only the remediation script misses harmful actions placed directly inside the detection script—both execute with full configured context.'
    ],
    faqs: [
      { q: 'Can detection scripts make system changes too?', a: 'Yes, Intune runs both detection and remediation scripts using the same execution host and privilege level.' },
      { q: 'Does deleting a remediation stop endpoints immediately?', a: 'Devices stop running it after their next policy sync; monitor IME logs to confirm removal.' },
      { q: 'Are remediation outputs logged centrally?', a: 'Intune stores status summaries, while deep forensic traces rely on endpoint EDR/PowerShell logging.' }
    ]
  },
  {
    slug: 'intune-win32-app-deployment-forensics',
    layoutVariant: 'reference',
    seoTitle: 'Intune Win32 App Deployment Forensics',
    title: 'Intune Win32 App Deployment Forensics: Auditing Rogue Packaged Installers',
    description: 'Investigate Intune MobileApp Create, Patch, and Assign events to detect unauthorized Win32 package pushes and inspect install command metadata safely.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Intune Win32 app forensics',
    mitreId: 'T1072',
    relatedRules: ['AV-011', 'AV-005'],
    readTime: '6 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'Intune Win32 app deployments distribute arbitrary installers and custom installCommandLine strings to targeted Windows devices over Microsoft-signed cloud delivery. Audit Create, Patch, and Assign MobileApp records inside IntuneAuditLogs and inspect app metadata via Microsoft Graph to catch rogue remote monitoring tools or unauthorized binaries pushed through MDM.',
    intro: [
      'Software deployment platforms represent a classic living-off-the-land cloud administration channel. Rather than fighting endpoint malware filters, adversaries with Intune access package legitimate dual-use tools or custom installers as Win32 corporate apps.',
      'Monitoring MobileApp lifecycle audits alongside software inventory baselines flags unapproved deployments early.'
    ],
    deepDive: [
      'Inspecting Win32LobApp objects via Graph exposes installCommandLine, uninstallCommandLine, and detectionRules—allowing defenders to spot unexpected silent flags, unapproved remote-support installers, or modified updates masquerading under familiar names.'
    ],
    scenario: [
      'A weekend IntuneAuditLogs alert caught Create MobileApp followed by Assign MobileApp for a package named AudioDriver-Update targeting 45 engineering laptops via app.admin@contoso-demo.invalid. Reviewing Graph metadata before removal uncovered an unapproved remote-access installer.'
    ],
    fieldTable: [
      ['OperationName', 'Create / Patch / Assign MobileApp', 'Unapproved app pushed outside release window'],
      ['ComponentName', 'MobileApps', 'Filters software lifecycle events cleanly'],
      ['Identity', 'Admin or automation principal publishing app', 'Verify against CI/CD app publisher identity'],
      ['Resources', 'MobileApp GUID and display name', 'Links audit log to Graph Win32LobApp record'],
      ['installCommandLine (Graph)', 'Command string executed by IME', 'Check for unapproved silent/remote tool flags'],
      ['Target Assignment', 'Required vs Available group targeting', 'Required forces silent push without user click']
    ],
    comparisonTitle: 'Required vs Available App Risk Profile',
    comparisonHeaders: ['Assignment Intent', 'User Consent Needed?', 'Forensic Risk'],
    comparisonRows: [
      ['Required', 'No (silent forced install)', 'High fleet-wide software push risk'],
      ['Available', 'Yes (Company Portal click)', 'Lower unless paired with social lure'],
      ['Uninstall', 'Forced removal of security agents', 'Critical if targeting EDR or VPN clients']
    ],
    jsonTitle: 'Sample MobileApp Deployment Audit Event',
    jsonSample: '{\n  "TimeGenerated": "2026-12-09T02:18:44Z",\n  "OperationName": "Assign MobileApp",\n  "ComponentName": "MobileApps",\n  "Result": "Success",\n  "Identity": "app.admin@contoso-demo.invalid",\n  "Resources": [{ "DisplayName": "AudioDriver-Update", "ResourceId": "00000000-0000-4000-8000-000000001040" }]\n}',
    jsonWalkthrough: [
      'Required Uninstall assignments deserve the same scrutiny as installs—attackers can strip endpoint security agents remotely.',
      'Query Graph /deviceAppManagement/mobileApps/{id} to preserve command lines and version history.'
    ],
    commandTitle: 'KQL Hunt for Unauthorized MobileApp Deployments',
    commandSample: 'IntuneAuditLogs\n| where TimeGenerated > ago(14d)\n| where ComponentName == "MobileApps"\n| where OperationName in ("Create MobileApp", "Patch MobileApp", "Assign MobileApp")\n| project TimeGenerated, OperationName, Identity, Result, Resources',
    commandOutputTitle: 'Sample MobileApp Audit Output',
    commandOutputSample: 'TimeGenerated         OperationName     Identity                         Result\n--------------------  ----------------  -------------------------------  -------\n2026-12-09T02:18:44Z  Assign MobileApp  app.admin@contoso-demo.invalid   Success',
    triageSteps: [
      'Filter IntuneAuditLogs for MobileApps create, patch, and assign actions.',
      'Retrieve app metadata via Graph to inspect installCommandLine, publisher, and assignment intent.',
      'Check if Required Uninstall targeted security software or EDR agents.',
      'Remove malicious assignments, isolate affected endpoints via EDR, and rotate packaging credentials.'
    ],
    verificationChecklist: [
      'Confirm Intune app publishing follows Multi-Admin Approval or automated CI/CD service principals.',
      'Verify no security-tool uninstall assignments remain active.',
      'Confirm affected endpoints were scanned for unexpected remote-access binaries.'
    ],
    pitfalls: [
      'Watching only app creation misses attackers patching or reassigning an existing trusted app slot with a new package payload.'
    ],
    faqs: [
      { q: 'Does IntuneAuditLogs show the .intunewin file hash?', a: 'No, retrieve package metadata via Graph and verify hashes from endpoint IME cache or EDR logs.' },
      { q: 'Can attackers push EDR uninstall commands via Intune?', a: 'Yes, an unapproved Required Uninstall assignment targeting Defender or third-party agents is a critical defense-evasion event.' },
      { q: 'Who holds permission to publish Win32 apps?', a: 'Intune Admins, Global Admins, or custom RBAC roles with Managed Apps create/assign rights.' }
    ]
  },
  {
    slug: 'intune-wipe-retire-device-audit-logs',
    layoutVariant: 'playbook',
    seoTitle: 'Intune Wipe & Retire Device Audit Trail',
    title: 'Intune Wipe & Retire Audits: Detecting Bulk Device Sabotage & Erased Logs',
    description: 'Monitor Wipe, Retire, and Delete ManagedDevice events in IntuneAuditLogs to catch destructive bulk-wipe sabotage and insider endpoint destruction.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Intune wipe retire audit',
    mitreId: 'T1485',
    relatedRules: ['AV-012', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'Remote Wipe and Retire commands in Intune can factory-reset corporate laptops and mobile devices across an entire organization within minutes. Audit Wipe, Retire, FreshStart, and Delete ManagedDevice operations inside IntuneAuditLogs with burst thresholds to detect rogue insider sabotage or destructive ransomware-style cleanup before mass outages hit.',
    intro: [
      'Few administrative mistakes or malicious actions inflict faster operational disruption than mass remote wiping. A hijacked helpdesk or Intune Admin account can queue hundreds of destructive device commands faster than staff can unplug machines.',
      'Monitoring Wipe and Retire velocity in near real time lets SOC teams halt compromised sessions while queued commands are still pending.'
    ],
    deepDive: [
      'Distinguish Retire (removes corporate work data while preserving personal files) from Wipe (full factory reset) and Delete (drops management record). A sudden spike across executive or IT devices indicates deliberate disruption rather than normal offboarding.'
    ],
    scenario: [
      'A compromised support technician account, tier2.desk@contoso-demo.invalid, queued 18 Wipe ManagedDevice commands across finance laptops within three minutes at 18:12 UTC. Alerting on IntuneAuditLogs burst counts suspended the account before offline laptops reconnected and pulled the reset command.'
    ],
    fieldTable: [
      ['OperationName', 'Wipe / Retire / FreshStart / Delete ManagedDevice', 'More than 3–5 wipes per hour per operator'],
      ['Identity', 'Admin executing the remote action', 'Verify against offboarding HR ticket queue'],
      ['Resources', 'Target device name and Intune DeviceId', 'Flags VIP, finance, or server-admin endpoints'],
      ['Result', 'Success confirms command queued server-side', 'Offline devices remain vulnerable until check-in'],
      ['TimeGenerated', 'UTC timestamp of queued action', 'Reveals rapid scripted burst spacing'],
      ['Correlation', 'Match Identity against Entra SignInLogs', 'Unusual IP or foreign ASN confirms takeover']
    ],
    comparisonTitle: 'Intune Destructive Device Actions',
    comparisonHeaders: ['Action', 'Data Impact', 'Typical Legit Trigger'],
    comparisonRows: [
      ['Retire', 'Removes work profile / corp apps', 'BYOD employee offboarding'],
      ['Wipe / FreshStart', 'Full OS reset clearing local data', 'Lost laptop or full rebuild'],
      ['Delete', 'Drops management record only', 'Decommissioned hardware cleanup']
    ],
    jsonTitle: 'Sample Wipe ManagedDevice Audit Entry',
    jsonSample: '{\n  "TimeGenerated": "2026-12-09T18:12:04Z",\n  "OperationName": "Wipe ManagedDevice",\n  "ComponentName": "ManagedDevice",\n  "Result": "Success",\n  "Identity": "tier2.desk@contoso-demo.invalid",\n  "Resources": [{ "DisplayName": "FIN-LAPTOP-042", "ResourceId": "00000000-0000-4000-8000-000000001055" }]\n}',
    jsonWalkthrough: [
      'Success in IntuneAuditLogs indicates Intune accepted and queued the wipe command—not necessarily that the device has finished resetting yet.',
      'Aggregate counts per Identity over 15-minute windows to catch automated wipe loops rapidly.'
    ],
    commandTitle: 'KQL Burst Detection for Device Wipe & Retire Actions',
    commandSample: 'IntuneAuditLogs\n| where TimeGenerated > ago(7d)\n| where OperationName in ("Wipe ManagedDevice", "Retire ManagedDevice", "FreshStart ManagedDevice", "Delete ManagedDevice")\n| summarize Devices=count(), Names=make_set(Resources, 10) by Identity, bin(TimeGenerated, 15m)\n| where Devices >= 5',
    commandOutputTitle: 'Sample Wipe Burst Alert',
    commandOutputSample: 'Identity                            TimeGenerated         Devices\n----------------------------------  --------------------  -------\ntier2.desk@contoso-demo.invalid     2026-12-09T18:00:00Z  18',
    triageSteps: [
      'Trigger immediate SIEM alert whenever a single operator wipes or retires >= 5 devices inside 15 minutes.',
      'Freeze the suspected admin account and revoke Entra sessions immediately.',
      'Coordinate with Microsoft Support or Intune admins to review queued wipe actions and notify offline users.',
      'Check BitLocker recovery key reads (if attackers tried harvesting keys prior to wiping).'
    ],
    verificationChecklist: [
      'Confirm Intune Multi-Admin Approval is enabled for Wipe and Retire where supported.',
      'Verify helpdesk RBAC scopes limit technicians to appropriate regional device groups.',
      'Document every affected device GUID for hardware recovery or replacement tracking.'
    ],
    pitfalls: [
      'Assuming Wipe only runs via the UI—compromised Graph app principals with DeviceManagementManagedDevices.PrivilegedOperations.All can queue bulk wipes silently.'
    ],
    faqs: [
      { q: 'Can a queued Intune wipe be cancelled once sent?', a: 'Once a wipe command reaches an online device it executes rapidly; offline devices may still receive it on reconnect unless handled urgently with support.' },
      { q: 'What protects against accidental or malicious mass wipes?', a: 'Least-privilege RBAC scope tags, PIM elevation, and Intune Multi-Admin Approval dramatically reduce blast radius.' },
      { q: 'Should Delete ManagedDevice be alerted too?', a: 'Yes, bulk deletions strip inventory visibility and unenroll endpoints from compliance tracking.' }
    ]
  },
  {
    slug: 'intune-remotelock-resetpasscode-audits',
    layoutVariant: 'reference',
    seoTitle: 'Intune RemoteLock & ResetPasscode Logs',
    title: 'Intune RemoteLock & ResetPasscode Logs: Detecting Physical Lockout Abuse',
    description: 'Audit RemoteLock, ResetPasscode, and BypassActivationLock events in IntuneAuditLogs to detect targeted harassment, theft prep, or helpdesk abuse.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Intune RemoteLock ResetPasscode audit',
    mitreId: 'T1486',
    relatedRules: ['AV-011'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'RemoteLock, ResetPasscode, and BypassActivationLock actions in Intune give helpdesk staff direct control over mobile and workstation lock screens. Auditing those commands inside IntuneAuditLogs prevents compromised operators from locking out executives, hijacking corporate iPhones via activation-lock bypass, or forcing password resets without verified user tickets.',
    intro: [
      'Attackers targeting executive availability or planning physical theft of corporate mobile devices exploit remote device-control actions rather than full OS wipes. A single ResetPasscode locks an executive out during an active incident.',
      'Tracking lock-screen and activation-lock actions ensures every invocation maps cleanly to an authentic support request.'
    ],
    deepDive: [
      'BypassActivationLock warrants extra scrutiny on iOS/iPadOS fleets because exposing or clearing Activation Lock strips anti-theft protections, making stolen hardware immediately reusable outside corporate management.'
    ],
    scenario: [
      'An alert in IntuneAuditLogs flagged ResetPasscode ManagedDevice targeting three executive iPads outside business hours under desk.agent@contoso-demo.invalid. Cross-checking ticket records showed zero user requests, prompting immediate session revocation and RBAC review.'
    ],
    fieldTable: [
      ['OperationName', 'RemoteLock / ResetPasscode / BypassActivationLock', 'Targets executive or VIP devices off-hours'],
      ['Identity', 'Operator or service principal running action', 'Must match authorized helpdesk shift'],
      ['Resources', 'Device display name and GUID', 'Cross-reference against executive asset tag list'],
      ['Result', 'Success confirms command issued', 'Triggers lockout or lock removal on check-in'],
      ['TimeGenerated', 'UTC request timestamp', 'Compare against open ITSM ticket creation time'],
      ['ComponentName', 'ManagedDevice', 'Filters device-control operations cleanly']
    ],
    comparisonTitle: 'Mobile Remote Action Risk Matrix',
    comparisonHeaders: ['Action', 'Immediate Effect', 'Abuse Scenario'],
    comparisonRows: [
      ['RemoteLock', 'Locks screen immediately', 'Disruption / denial of access'],
      ['ResetPasscode', 'Replaces device unlock PIN', 'Device hijack or executive lockout'],
      ['BypassActivationLock', 'Clears Apple anti-theft lock', 'Physical theft monetization']
    ],
    jsonTitle: 'Sample ResetPasscode AuditData Record',
    jsonSample: '{\n  "TimeGenerated": "2026-12-10T06:04:15Z",\n  "OperationName": "ResetPasscode ManagedDevice",\n  "ComponentName": "ManagedDevice",\n  "Result": "Success",\n  "Identity": "desk.agent@contoso-demo.invalid",\n  "Resources": [{ "DisplayName": "EXEC-IPAD-09", "ResourceId": "00000000-0000-4000-8000-000000001062" }]\n}',
    jsonWalkthrough: [
      'Correlate every ResetPasscode event with ITSM ticket IDs and verify operator sign-in origin in Entra SignInLogs.',
      'Pay special attention to repeated RemoteLock calls across multiple users in one shift.'
    ],
    commandTitle: 'KQL Query for RemoteLock & Passcode Resets',
    commandSample: 'IntuneAuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any ("RemoteLock", "ResetPasscode", "BypassActivationLock")\n| project TimeGenerated, OperationName, Identity, Result, Resources',
    commandOutputTitle: 'Sample Device-Control Log Rows',
    commandOutputSample: 'TimeGenerated         OperationName                Identity                          Result\n--------------------  ---------------------------  --------------------------------  -------\n2026-12-10T06:04:15Z  ResetPasscode ManagedDevice  desk.agent@contoso-demo.invalid   Success',
    triageSteps: [
      'Filter IntuneAuditLogs for RemoteLock, ResetPasscode, and BypassActivationLock events.',
      'Cross-check target device ownership and verify a matching helpdesk ticket existed.',
      'Audit Entra SignInLogs for the executing Identity to rule out session hijack.',
      'Review Intune RBAC assignments to confirm executive devices sit inside restricted scope tags.'
    ],
    verificationChecklist: [
      'Confirm VIP devices are segregated using dedicated Intune scope tags and RBAC restrictions.',
      'Verify temporary reset passcodes are never pasted inside unencrypted email threads.',
      'Confirm BypassActivationLock permissions are restricted to senior hardware admins only.'
    ],
    pitfalls: [
      'Granting broad Help Desk Operator roles across All Devices allows any junior technician account to lock or reset executive mobile hardware.'
    ],
    faqs: [
      { q: 'Does ResetPasscode expose the new PIN inside IntuneAuditLogs?', a: 'No, audit logs record that the reset occurred without printing the sensitive passcode value.' },
      { q: 'Can admins restrict remote lock on executive devices?', a: 'Yes, assign Intune scope tags and limit helpdesk custom roles exclusively to regional standard-user groups.' },
      { q: 'Should RemoteLock events correlate with AV-011?', a: 'Yes, treat unauthorized device lockouts alongside password resets and privilege-abuse alerts.' }
    ]
  },
  {
    slug: 'intune-rbac-roledefinition-tampering',
    layoutVariant: 'walkthrough',
    seoTitle: 'Intune RBAC RoleDefinition Tampering',
    title: 'Intune RBAC RoleDefinition Tampering: Detecting MDM Privilege Escalation',
    description: 'Audit Create/Patch RoleDefinition and RoleAssignment events in IntuneAuditLogs to detect silent MDM privilege escalation outside Entra directory roles.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Intune RBAC role tampering',
    mitreId: 'T1098',
    relatedRules: ['AV-011'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'Microsoft Intune maintains its own RoleDefinition and RoleAssignment RBAC layer inside Endpoint Manager, separate from standard Entra ID directory roles. Auditing Create and Patch RoleDefinition plus RoleAssignment changes in IntuneAuditLogs detects stealthy privilege escalation where attackers grant themselves script-push, wipe, or policy-edit rights without appearing in AV-011 directory role alerts.',
    intro: [
      'Defenders monitoring Entra Add member to role (AV-011) catch Global and Intune Administrator grants immediately, yet custom Intune RBAC edits fly right underneath that radar.',
      'Adding a single permission like DeviceManagementScript Create to an ordinary helpdesk custom role effectively upgrades that entire support team into fleet-wide code execution admins.'
    ],
    deepDive: [
      'Always audit both RoleDefinition mutations (changing what a role can do) and RoleAssignment mutations (who gets the role and over which Scope Tags). Expanding a scope tag from Regional-Branch to Default widens authority across the entire tenant.'
    ],
    scenario: [
      'During a periodic privilege review, analysts inspected IntuneAuditLogs and found Patch RoleDefinition modifying the Helpdesk-Tier1 role to include DeviceConfiguration and RemoteScript rights via iam.ops@contoso-demo.invalid. Entra directory roles showed zero changes, proving the need for native Intune RBAC auditing.'
    ],
    fieldTable: [
      ['OperationName', 'Create/Patch RoleDefinition or RoleAssignment', 'Unexpected RBAC edit outside IAM sprint'],
      ['ComponentName', 'RoleBasedAccessControl', 'Isolates Intune permission mutations'],
      ['Identity', 'Admin altering the role or assignment', 'Verify against PIM elevation window'],
      ['Resources', 'Role name and GUID modified', 'Flags built-in or custom helpdesk role'],
      ['Properties', 'Added rights or expanded Scope Tags', 'Script, Wipe, or Default Scope additions'],
      ['Result', 'Success confirms active privilege grant', 'Immediate risk of cross-fleet MDM abuse']
    ],
    comparisonTitle: 'Entra Roles vs Intune Custom RBAC',
    comparisonHeaders: ['Layer', 'Visible in AV-011 Entra Logs?', 'Key Escalation Risk'],
    comparisonRows: [
      ['Entra Intune Administrator', 'Yes (Add member to role)', 'Full MDM control tenant-wide'],
      ['Intune RoleDefinition', 'No (IntuneAuditLogs only)', 'Silent injection of Script/Wipe rights'],
      ['Intune Scope Tag Expansion', 'No (IntuneAuditLogs only)', 'Broadens regional admin to All Devices']
    ],
    jsonTitle: 'Sample Intune RoleDefinition Edit Event',
    jsonSample: '{\n  "TimeGenerated": "2026-12-10T16:33:50Z",\n  "OperationName": "Patch RoleDefinition",\n  "ComponentName": "RoleBasedAccessControl",\n  "Result": "Success",\n  "Identity": "iam.ops@contoso-demo.invalid",\n  "Resources": [{ "DisplayName": "Helpdesk-Tier1", "ResourceId": "00000000-0000-4000-8000-000000001071" }],\n  "Properties": { "AddedAction": "DeviceManagementScript_Create" }\n}',
    jsonWalkthrough: [
      'Even a narrow custom role becomes critical if DeviceManagementScript_Create or ManagedDevice_Wipe is appended.',
      'Audit all Entra group members assigned to that RoleDefinition immediately afterward.'
    ],
    commandTitle: 'KQL Hunt for Intune RBAC Changes',
    commandSample: 'IntuneAuditLogs\n| where TimeGenerated > ago(30d)\n| where ComponentName == "RoleBasedAccessControl" or OperationName has_any ("RoleDefinition", "RoleAssignment")\n| project TimeGenerated, OperationName, Identity, Result, Resources, Properties',
    commandOutputTitle: 'Sample RBAC Alert Row',
    commandOutputSample: 'TimeGenerated         OperationName         Identity                      Result\n--------------------  --------------------  ----------------------------  -------\n2026-12-10T16:33:50Z  Patch RoleDefinition  iam.ops@contoso-demo.invalid  Success',
    triageSteps: [
      'Export Intune RBAC audit records covering the last 30 days.',
      'Diff current custom RoleDefinitions against approved least-privilege JSON templates.',
      'Inspect Scope Tag memberships on every modified RoleAssignment.',
      'Revert unauthorized rights and audit actions taken by members of the altered role since TimeGenerated.'
    ],
    verificationChecklist: [
      'Confirm no custom helpdesk role holds script creation, wipe, or compliance delete permissions.',
      'Verify Intune RoleAssignment target groups are reviewed quarterly alongside Entra PIM.',
      'Confirm Default scope tag is never unintentionally added to regional admin groups.'
    ],
    pitfalls: [
      'Assuming Entra ID PIM access reviews automatically audit custom Intune RBAC role definitions leaves a major MDM privilege-escalation gap.'
    ],
    faqs: [
      { q: 'Does Intune RoleDefinition support PIM directly?', a: 'Use Entra Privileged Identity Management for groups assigned to Intune custom roles to achieve just-in-time elevation.' },
      { q: 'Can built-in Intune roles be edited?', a: 'Built-in role definitions are locked, though their RoleAssignments and Scope Tags can still be modified.' },
      { q: 'What event confirms a new admin got an Intune role?', a: 'Watch both Create RoleAssignment in IntuneAuditLogs and group-add events in Entra AuditLogs.' }
    ]
  },
  {
    slug: 'intune-dem-enrollment-token-abuse-hunt',
    layoutVariant: 'hunting',
    seoTitle: 'Intune DEM Enrollment Token Abuse Hunt',
    title: 'Intune DEM Enrollment Abuse: Hunting Bulk Rogue Device Registrations',
    description: 'Monitor Intune Device Enrollment Manager (DEM) additions and bulk enrollment spikes to stop attackers bypassing device limits and enrolling rogue hosts.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Intune DEM enrollment abuse',
    mitreId: 'T1098',
    relatedRules: ['AV-011', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'A Device Enrollment Manager (DEM) account in Intune can enroll up to 1,000 devices under a single identity, bypassing standard per-user device limits. Audit DEM role assignments and sudden enrollment spikes in IntuneAuditLogs and Entra AuditLogs to catch attackers registering rogue VMs or shadow endpoints as trusted corporate assets.',
    intro: [
      'Standard employees hit strict Intune enrollment caps—often five to fifteen devices—making abnormal bulk enrollment easy to spot. DEM accounts intentionally lift that ceiling for kiosk and warehouse provisioning teams.',
      'Because compromised DEM credentials enjoy high enrollment capacity and minimal friction, they represent a prime target for unauthorized device injection.'
    ],
    deepDive: [
      'Combining IntuneAuditLogs DEM account additions with Entra SignInLogs and device-join telemetry highlights anomalous DEM registrations occurring from unexpected ASNs or outside scheduled warehouse imaging windows.'
    ],
    scenario: [
      'An attacker took over provisioning.dem@contoso-demo.invalid from 198.51.100.167 and enrolled 6 virtual Windows hosts over 20 minutes. Spotting the abnormal DEM enrollment velocity in Intune logs halted registration before those hosts satisfied device-based Conditional Access.'
    ],
    fieldTable: [
      ['OperationName', 'Create DeviceEnrollmentManager / Enroll Device', 'New DEM grant or off-hours enrollment spike'],
      ['Identity', 'DEM account or admin granting DEM status', 'Compromised kiosk/provisioning account'],
      ['DeviceCount', 'Rolling 24h enrollments per DEM identity', 'Spike outside planned hardware deployment'],
      ['OS / Model', 'Enrolled device platform and hardware model', 'Virtual Machine / Hyper-V vs approved OEM'],
      ['Result', 'Success confirms managed record created', 'Immediately eligible for corporate apps/CA'],
      ['ClientIP (Entra)', 'Enrollment session origin IP', 'External VPS or residential proxy ASN']
    ],
    comparisonTitle: 'Standard User vs DEM Enrollment Risk',
    comparisonHeaders: ['Capability', 'Standard User', 'Device Enrollment Manager (DEM)'],
    comparisonRows: [
      ['Device Cap', 'Typically 5–15 devices', 'Up to 1,000 devices'],
      ['MFA / CA Friction', 'Strict interactive controls', 'Often misconfigured with exclusions'],
      ['Abuse Visibility', 'Low noise, easy anomaly', 'Needs explicit baseline + hardware checks']
    ],
    jsonTitle: 'Sample DEM Role Addition Audit Record',
    jsonSample: '{\n  "TimeGenerated": "2026-12-11T04:08:19Z",\n  "OperationName": "Create DeviceEnrollmentManager",\n  "ComponentName": "Enrollment",\n  "Result": "Success",\n  "Identity": "intune.ops@contoso-demo.invalid",\n  "Resources": [{ "DisplayName": "provisioning.dem@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'Every new DEM account creation should require documented ticket justification and strong phishing-resistant MFA.',
      'Pivot into Entra device logs for all devices registered by that DEM UPN after TimeGenerated.'
    ],
    commandTitle: 'KQL Hunt for Unusual DEM Enrollment Activity',
    commandSample: 'IntuneAuditLogs\n| where TimeGenerated > ago(30d)\n| where OperationName has_any ("DeviceEnrollmentManager", "Enroll")\n| project TimeGenerated, OperationName, Identity, Result, Resources',
    commandOutputTitle: 'Sample DEM Audit Hits',
    commandOutputSample: 'TimeGenerated         OperationName                   Identity                        Result\n--------------------  ------------------------------  ------------------------------  -------\n2026-12-11T04:08:19Z  Create DeviceEnrollmentManager  intune.ops@contoso-demo.invalid Success',
    triageSteps: [
      'Review all active DEM accounts and verify each corresponds to an active provisioning workflow.',
      'Check Entra AuditLogs and Intune logs for devices enrolled by DEM identities from non-corporate IPs.',
      'Inspect hardware manufacturer/model fields to separate corporate OEM hardware from rogue cloud VMs.',
      'Remove unneeded DEM accounts and enforce enrollment restrictions blocking unapproved platforms.'
    ],
    verificationChecklist: [
      'Confirm DEM accounts are protected by phishing-resistant MFA and restricted locations.',
      'Verify zero rogue Virtual Machine records remain marked Compliant.',
      'Confirm enrollment restrictions block personal or unapproved OS builds.'
    ],
    pitfalls: [
      'Leaving stale DEM accounts active with Conditional Access MFA exemptions creates an enduring backdoor for device registration.'
    ],
    faqs: [
      { q: 'Can DEM accounts enroll devices without user interaction?', a: 'They simplify bulk provisioning, though modern Windows Autopilot reduces the need for long-lived DEM credentials.' },
      { q: 'Does deleting a DEM user wipe already-enrolled devices?', a: 'No, existing devices stay managed; explicitly audit and retire any unauthorized machines.' },
      { q: 'How many devices can one DEM account hold?', a: 'Microsoft Intune permits up to 1,000 devices per DEM account.' }
    ]
  },
  {
    slug: 'intune-bitlocker-recovery-key-audit',
    layoutVariant: 'reference',
    seoTitle: 'Intune BitLocker Key View Auditing',
    title: 'Intune BitLocker Recovery Key Auditing: Detecting Unauthorized Key Reads',
    description: 'Audit Read BitLocker key events in Entra ID AuditLogs to detect insiders or attackers harvesting disk encryption recovery keys across managed devices.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Intune BitLocker recovery key audit',
    mitreId: 'T1552',
    relatedRules: ['AV-011', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'Every time an administrator or helpdesk operator reveals a device’s BitLocker recovery key stored in Microsoft Entra ID or Intune, Entra AuditLogs records a Read BitLocker key event with actor, timestamp, and TargetResources device ID. Hunting bulk key views catches insider harvesting or pre-theft credential collection before encrypted drives are unlocked offline.',
    intro: [
      'Full-disk encryption protects lost or stolen corporate laptops only as long as recovery keys remain tightly guarded. A compromised Intune or Cloud Device Administrator session can browse devices and copy 48-digit BitLocker recovery keys in seconds.',
      'Fortunately, Microsoft Entra ID logs explicit Read BitLocker key audit events inside AuditLogs—making unauthorized scraping highly detectable.'
    ],
    deepDive: [
      'Normal helpdesk key retrievals happen singly alongside an active user boot-lock call. Multiple Read BitLocker key events targeting disparate executives or spanning multiple devices within minutes strongly signals automated enumeration or insider collection.'
    ],
    scenario: [
      'Shortly after an anomalous login from 203.0.113.190 on support.admin@contoso-demo.invalid, AuditLogs captured 9 Read BitLocker key entries covering laptops across Legal and Finance within six minutes. Immediate revocation and forced BitLocker key rotation neutralized offline decryption exposure.'
    ],
    fieldTable: [
      ['OperationName', 'Read BitLocker key', 'Any bulk retrieval across multiple devices'],
      ['InitiatedBy.user.userPrincipalName', 'Operator reading the key', 'Unexpected role or non-helpdesk identity'],
      ['InitiatedBy.user.ipAddress', 'Source IP of key viewer', 'Off-VPN or foreign ASN address'],
      ['TargetResources[].displayName', 'Device name whose key was viewed', 'VIP, Finance, or Legal endpoint'],
      ['Result', 'success / failure', 'success means 48-digit key was displayed'],
      ['AdditionalDetails', 'Key ID / object metadata', 'Identifies specific escrow key requiring rotation']
    ],
    comparisonTitle: 'Normal vs Suspicious BitLocker Key Reads',
    comparisonHeaders: ['Pattern', 'Benign Helpdesk', 'Harvesting Indicator'],
    comparisonRows: [
      ['Volume / Velocity', '1 key tied to open ticket', '>= 3 distinct devices in 10 minutes'],
      ['Actor Context', 'On-shift helpdesk IP/device', 'Off-hours or anomalous Entra SignInLog'],
      ['Target Selection', 'User calling in for reboot lock', 'Executives, Legal, R&D laptops sequentially']
    ],
    jsonTitle: 'Representative Read BitLocker key Entra AuditLog',
    jsonSample: '{\n  "activityDateTime": "2026-12-11T23:14:22Z",\n  "operationType": "Read BitLocker key",\n  "result": "success",\n  "initiatedBy": {\n    "user": {\n      "userPrincipalName": "support.admin@contoso-demo.invalid",\n      "ipAddress": "203.0.113.190"\n    }\n  },\n  "targetResources": [\n    { "displayName": "LEGAL-LT-014", "type": "Device" }\n  ]\n}',
    jsonWalkthrough: [
      'Entra records both the initiating user IP and the exact target device name, making ticket verification straightforward.',
      'Trigger immediate BitLocker recovery-key rotation on any confirmed exposed device once online.'
    ],
    commandTitle: 'KQL Hunt for Bulk BitLocker Recovery Key Reads',
    commandSample: 'AuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName has "BitLocker"\n| summarize KeysRead=count(), Devices=make_set(TargetResources) by tostring(InitiatedBy.user.userPrincipalName), bin(TimeGenerated, 1h)\n| where KeysRead >= 3',
    commandOutputTitle: 'Sample Key Read Burst Output',
    commandOutputSample: 'InitiatedBy_user_userPrincipalName   TimeGenerated         KeysRead\n-----------------------------------  --------------------  --------\nsupport.admin@contoso-demo.invalid   2026-12-11T23:00:00Z  9',
    triageSteps: [
      'Export Entra AuditLogs filtered for OperationName containing BitLocker into AuditVane or Log Analytics.',
      'Correlate every key read against open ITSM reboot/recovery tickets.',
      'Check InitiatedBy IP against Entra SignInLogs and AV-009 multi-country alerts.',
      'Rotate BitLocker recovery protectors on exposed laptops via Intune remote action or scripted rotation.'
    ],
    verificationChecklist: [
      'Confirm every exposed device received a fresh escrowed BitLocker recovery password.',
      'Verify Helpdesk roles follow least privilege and require PIM activation to view keys.',
      'Confirm endpoint disk-encryption policy remains enforced without tampering.'
    ],
    pitfalls: [
      'Monitoring only IntuneAuditLogs misses BitLocker key reads stored in Entra AuditLogs—always query Entra AuditLogs directly.'
    ],
    faqs: [
      { q: 'Does Entra log which exact key ID was viewed?', a: 'Yes, AdditionalDetails or TargetResources often carry the recovery key object metadata linked to the device.' },
      { q: 'Can standard users read their own BitLocker key?', a: 'Yes via My Account if allowed by tenant policy; monitor abnormal self-service reads alongside admin reads.' },
      { q: 'Should I rotate keys after an unauthorized read?', a: 'Yes, immediately rotate the BitLocker recovery protector once the affected endpoint checks in.' }
    ]
  },
  {
    slug: 'entra-windows-laps-password-read-audit',
    layoutVariant: 'playbook',
    seoTitle: 'Windows LAPS Password Read Auditing',
    title: 'Windows LAPS Password Read Auditing: Hunting Local Admin Escrow Reads',
    description: 'Detect unauthorized Windows LAPS local administrator password retrievals in Entra AuditLogs to catch lateral movement prep and helpdesk abuse.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Windows LAPS password read audit',
    mitreId: 'T1552',
    relatedRules: ['AV-011', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'Microsoft Entra Windows LAPS stores unique rotating local administrator passwords in the cloud for joined endpoints. Every admin retrieval generates a Recover local administrator password event in Entra AuditLogs. Auditing spikes or unapproved reads prevents attackers from harvesting local admin credentials across endpoints for lateral movement.',
    intro: [
      'Windows LAPS eliminates shared local administrator passwords across fleets, yet centralizing cloud escrow makes the read API a high-value target for compromised helpdesk or Cloud Device Administrator accounts.',
      'Because legitimate LAPS retrievals tie directly to hands-on troubleshooting tickets, anomalous bulk reads produce an exceptionally clean detection signal.'
    ],
    deepDive: [
      'Review InitiatedBy user and IP details inside Entra AuditLogs alongside any app-only Graph callers holding DeviceLocalCredential.Read.All. Rotating compromised LAPS passwords afterward happens automatically on the next device check-in policy cycle or manual force.'
    ],
    scenario: [
      'An alert caught desk.contractor@contoso-demo.invalid issuing 14 Recover local administrator password calls across server-admin workstations from 192.0.2.182 during a lunch break. Revoking the session and forcing immediate LAPS rotation prevented offline local-admin reuse.'
    ],
    fieldTable: [
      ['OperationName', 'Recover local administrator password', 'Burst across unrelated workstations'],
      ['InitiatedBy.user.userPrincipalName', 'Operator reading the LAPS password', 'Contractor or unexpected admin tier'],
      ['InitiatedBy.app.displayName', 'App principal if queried via Graph', 'Unapproved automation holding Read.All'],
      ['TargetResources[].displayName', 'Endpoint whose local password was read', 'Prioritize PAWs and admin workstations'],
      ['Result', 'success / failure', 'success indicates plaintext password returned'],
      ['InitiatedBy.user.ipAddress', 'Source IP retrieving the secret', 'Unfamiliar VPN or foreign IP']
    ],
    comparisonTitle: 'BitLocker Key vs Windows LAPS Audit Signals',
    comparisonHeaders: ['Secret', 'Primary Exposure', 'Post-Leak Fix'],
    comparisonRows: [
      ['BitLocker Recovery Key', 'Offline disk decryption if stolen', 'Rotate recovery protector'],
      ['Windows LAPS Password', 'Interactive/remote local Admin logon', 'Force immediate LAPS password rotation'],
      ['Both Together', 'Full local takeover & extraction risk', 'Isolate host + revoke admin session']
    ],
    jsonTitle: 'Sample Windows LAPS Retrieval Entra AuditLog',
    jsonSample: '{\n  "activityDateTime": "2026-12-12T12:19:45Z",\n  "operationType": "Recover local administrator password",\n  "result": "success",\n  "initiatedBy": {\n    "user": {\n      "userPrincipalName": "desk.contractor@contoso-demo.invalid",\n      "ipAddress": "192.0.2.182"\n    }\n  },\n  "targetResources": [\n    { "displayName": "IT-PAW-007", "type": "Device" }\n  ]\n}',
    jsonWalkthrough: [
      'Any LAPS read targeting IT-PAW or privileged engineering devices warrants immediate manual verification.',
      'Check MicrosoftGraphActivityLogs too if an app registration holds DeviceLocalCredential.Read.All.'
    ],
    commandTitle: 'KQL Hunt for Bulk Windows LAPS Password Reads',
    commandSample: 'AuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName has_any ("local administrator password", "LAPS")\n| summarize Reads=count(), Targets=make_set(TargetResources) by tostring(InitiatedBy.user.userPrincipalName), bin(TimeGenerated, 1h)\n| where Reads >= 3',
    commandOutputTitle: 'Sample LAPS Burst Output',
    commandOutputSample: 'InitiatedBy_user_userPrincipalName     TimeGenerated         Reads\n-------------------------------------  --------------------  -----\ndesk.contractor@contoso-demo.invalid   2026-12-12T12:00:00Z  14',
    triageSteps: [
      'Query Entra AuditLogs for Windows LAPS recovery events across the incident window.',
      'Validate every target workstation against documented support tickets.',
      'Disable compromised operator sessions and trigger forced password rotation on affected devices.',
      'Review Graph API permissions for overprivileged apps holding DeviceLocalCredential.Read.All.'
    ],
    verificationChecklist: [
      'Confirm affected endpoints rotated their local administrator passwords successfully.',
      'Verify LAPS policy configures short automatic password rotation intervals.',
      'Confirm privileged admin workstations are segregated under stricter Intune RBAC scopes.'
    ],
    pitfalls: [
      'Assuming failed LAPS reads are harmless—repeated failures signal attackers probing which roles hold escrow read rights.'
    ],
    faqs: [
      { q: 'Does Entra AuditLogs print the LAPS password itself?', a: 'No, only the access event, target device, actor, and outcome are logged.' },
      { q: 'How can I grant LAPS access safely?', a: 'Use custom Entra roles scoped to specific administrative units instead of tenant-wide Cloud Device Administrator.' },
      { q: 'Does AuditVane handle Entra AuditLogs JSON directly?', a: 'Yes, drop exported Entra Audit JSON files into AuditVane locally to inspect InitiatedBy and TargetResources cleanly.' }
    ]
  },
  {
    slug: 'intune-mdm-enrollment-hijacking-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'MDM Enrollment Hijacking Forensics',
    title: 'MDM Enrollment Hijacking: Detecting Rogue Device Joins Bypassing CA',
    description: 'Audit Entra Add device, Register device, and Intune enrollment events to catch attackers registering rogue endpoints that bypass Conditional Access.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'MDM enrollment hijacking logs',
    mitreId: 'T1098',
    relatedRules: ['AV-006', 'AV-004'],
    readTime: '7 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'When Conditional Access requires a compliant or Entra-joined device, attackers holding stolen user credentials try registering an attacker-controlled VM or mobile phone via Intune MDM enrollment. Hunt Entra AuditLogs Add device and Register device events paired with foreign SignInLogs IPs and non-corporate hardware models to stop device-trust hijacking.',
    intro: [
      'Device-based Conditional Access blocks stolen passwords on unmanaged laptops, so adversaries pivot straight to enrolling their own machine into your tenant if self-service enrollment lacks restriction.',
      'Once enrolled, the rogue host obtains a Primary Refresh Token (PRT) and potentially passes compliance checks unless enrollment restrictions stop it first.'
    ],
    deepDive: [
      'Correlate Add device and Register device events inside Entra AuditLogs with Intune device compliance properties (Manufacturer, Model, OS version) and SignInLogs Device Enrollment IPs. Catching unrecognized Linux, Android, or VMware/VirtualBox joins prevents durable PRT persistence.'
    ],
    scenario: [
      'A compromised finance account, cfo.assistant@contoso-demo.invalid, signed in from 198.51.100.221 and triggered Add device followed by MDM enrollment for a host reporting Virtual Machine hardware. Catching the enrollment in AuditLogs allowed analysts to wipe the record and block corporate-identifier enrollment bypasses.'
    ],
    fieldTable: [
      ['OperationName', 'Add device / Register device / Add registered owner', 'Device added immediately after risky sign-in'],
      ['TargetResources', 'New device name, DeviceId, TrustType', 'Unexpected personal or VM-named host'],
      ['InitiatedBy.user.ipAddress', 'Source IP registering the device', 'Off-VPN, residential proxy, or foreign ASN'],
      ['Device Model (Intune)', 'OEM hardware identifier', 'Virtual Machine, Hyper-V, or unapproved phone'],
      ['TrustType', 'AzureAd (Entra joined) vs Workplace (registered)', 'Entra join grants stronger persistent trust'],
      ['ConditionalAccessStatus', 'Enrollment gate CA verdict', 'Verify whether MFA + corporate location fired']
    ],
    comparisonTitle: 'Device Trust Hijack Indicators',
    comparisonHeaders: ['Attribute', 'Corporate Rollout', 'Hijacking Indicator'],
    comparisonRows: [
      ['Enrollment Method', 'Autopilot / Corporate identifier', 'Ad-hoc self-service join from unknown IP'],
      ['Hardware Model', 'Standard Lenovo/Dell/Apple OEM', 'Generic VM / VirtualBox / emulator'],
      ['Post-Join Sign-In', 'Corporate office or VPN egress', 'Immediate Exchange/SharePoint scrape from VPS']
    ],
    jsonTitle: 'Sample Entra AuditLog Add device Event',
    jsonSample: '{\n  "activityDateTime": "2026-12-12T19:02:14Z",\n  "operationType": "Add device",\n  "result": "success",\n  "initiatedBy": {\n    "user": {\n      "userPrincipalName": "cfo.assistant@contoso-demo.invalid",\n      "ipAddress": "198.51.100.221"\n    }\n  },\n  "targetResources": [\n    { "displayName": "WIN11-VIRTUAL-88", "type": "Device" }\n  ]\n}',
    jsonWalkthrough: [
      'A newly added device linked right after an AV-004 MFA change or AV-006 anomalous sign-in strongly indicates device persistence.',
      'Disable and delete unauthorized devices in Entra ID so any issued PRT is immediately invalidated.'
    ],
    commandTitle: 'KQL Hunt for New Device Joins From Anomalous IPs',
    commandSample: 'AuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName in ("Add device", "Register device")\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources, Result',
    commandOutputTitle: 'Sample Device Registration Output',
    commandOutputSample: 'TimeGenerated         OperationName  TargetDevice       InitiatedBy\n--------------------  -------------  -----------------  -------------------------------------\n2026-12-12T19:02:14Z  Add device     WIN11-VIRTUAL-88   cfo.assistant@contoso-demo.invalid',
    triageSteps: [
      'Pull Add device and Register device events from Entra AuditLogs and join with SignInLogs.',
      'Inspect Intune hardware attributes for virtual machines, unrecognized OS versions, or unexpected locations.',
      'Disable the rogue device object inside Entra ID and revoke user sign-in sessions.',
      'Configure Intune enrollment device platform restrictions to allow only approved corporate Autopilot/identifiers.'
    ],
    verificationChecklist: [
      'Confirm Intune enrollment restrictions block personally owned devices where not required.',
      'Verify Conditional Access requires phishing-resistant MFA during device registration.',
      'Confirm the rogue device holds zero remaining refresh tokens or access grants.'
    ],
    pitfalls: [
      'Resetting a compromised user’s password without disabling the attacker’s enrolled device leaves persistent PRT access partially exploitable until explicitly revoked.'
    ],
    faqs: [
      { q: 'Does Entra disable vs delete matter?', a: 'Disabling blocks authentication quickly while preserving forensic metadata; delete only after documenting device IDs and timestamps.' },
      { q: 'How do Autopilot identifiers stop hijacking?', a: 'Blocking personal Windows enrollment forces only pre-registered corporate hardware serials to join Intune.' },
      { q: 'Does AuditVane flag related MFA/device changes?', a: 'AV-004 highlights MFA mutations often paired with rogue device registrations during account takeovers.' }
    ]
  },
  {
    slug: 'mda-oauth-app-governance-alert-triage',
    layoutVariant: 'playbook',
    seoTitle: 'MDA OAuth App Governance Alert Triage',
    title: 'MDA OAuth App Governance Alert Triage: Investigating Overprivileged Apps',
    description: 'Triage Microsoft Defender for Cloud Apps App Governance alerts for overprivileged OAuth grants, new credentials, and unusual mail or file API spikes.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'MDA OAuth app governance',
    mitreId: 'T1528',
    relatedRules: ['AV-005', 'AV-007'],
    readTime: '7 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'Defender for Cloud Apps (MDA) App Governance alerts surface anomalous OAuth behavior—such as sudden credential additions, overprivileged Mail.Read or Files.Read.All scopes, or dormant apps suddenly scraping Graph APIs. Triage alerts by validating AppId lineage in Entra AuditLogs (AV-005), inspecting MicrosoftGraphActivityLogs usage, and disabling risky service principals.',
    intro: [
      'Entra AuditLogs tells defenders when an OAuth app received consent, yet silent apps can sit dormant for weeks before activating maliciously. MDA App Governance closes that gap by monitoring runtime API consumption, privilege creep, and credential age.',
      'Structured triage turns noisy overprivileged-app notices into decisive containment for illicit consent grants and hijacked enterprise apps.'
    ],
    deepDive: [
      'Focus triage on three high-signal categories: apps marked unverified publisher with high Graph data reads, existing apps receiving unexpected new client secrets or certificates, and dormant apps suddenly contacting sensitive mailboxes or SharePoint libraries.'
    ],
    scenario: [
      'App Governance fired a high-severity alert on a forgotten invoice-sync integration suddenly reading thousands of mailbox messages after a new client secret was added from 203.0.113.21. Correlating AV-005 Entra AuditLogs confirmed unauthorized credential addition and triggered immediate service principal disablement.'
    ],
    fieldTable: [
      ['AlertTitle / Policy', 'MDA App Governance alert category', 'Prioritize anomalous data spike & new credential'],
      ['AppId / ServicePrincipalId', 'Identity of the OAuth application', 'Pivot key into Entra & Graph Activity Logs'],
      ['Publisher Verification', 'Microsoft verified vs unverified tenant app', 'Unverified external multi-tenant apps = high risk'],
      ['Privileges / Scopes', 'Granted Graph permissions (Mail.ReadWrite, etc.)', 'High-impact scopes justify rapid disablement'],
      ['Data Usage Volume', 'Bytes/records accessed over rolling window', 'Sharp jump above historical baseline'],
      ['Consented By', 'User or admin approving consent', 'Verify against AV-005 consent events']
    ],
    comparisonTitle: 'Entra Consent Logs vs MDA App Governance',
    comparisonHeaders: ['Capability', 'Entra AuditLogs (AV-005)', 'MDA App Governance'],
    comparisonRows: [
      ['Initial Grant / Secret Add', 'Yes (real-time)', 'Yes (enriched policy alerts)'],
      ['Runtime Usage Anomaly', 'No', 'Yes (mail/file volume spikes)'],
      ['Dormant App Reactivation', 'Hard to baseline manually', 'Built-in detection policy']
    ],
    jsonTitle: 'Representative MDA App Governance Alert Metadata',
    jsonSample: '{\n  "alertTime": "2026-12-13T11:15:00Z",\n  "policyName": "Anomalous mail access by OAuth app",\n  "severity": "High",\n  "appId": "00000000-0000-4000-8000-000000001105",\n  "displayName": "Legacy-Invoice-Sync",\n  "publisherVerified": false,\n  "scopes": ["Mail.Read", "Files.Read.All"],\n  "triggerReason": "Credential added followed by 14x mail read spike"\n}',
    jsonWalkthrough: [
      'Use appId to inspect recent Add service principal credentials entries in Entra AuditLogs.',
      'Check MicrosoftGraphActivityLogs for calling IPAddress and exact RequestUri patterns.'
    ],
    commandTitle: 'KQL Join App Governance Alert to Entra AuditLogs',
    commandSample: 'AuditLogs\n| where TimeGenerated > ago(14d)\n| where OperationName in ("Add service principal credentials", "Add OAuth2PermissionGrant", "Consent to application")\n| where TargetResources has "00000000-0000-4000-8000-000000001105"\n| project TimeGenerated, OperationName, InitiatedBy, TargetResources',
    commandOutputTitle: 'Sample App Lineage Output',
    commandOutputSample: 'TimeGenerated         OperationName                      InitiatedBy\n--------------------  ---------------------------------  -------------------------------\n2026-12-13T10:58:12Z  Add service principal credentials  dev.admin@contoso-demo.invalid',
    triageSteps: [
      'Confirm whether the flagged AppId is an approved internal or vendor enterprise application.',
      'Check Entra AuditLogs for recent consent grants, role additions, or new secrets/certificates (AV-005).',
      'Inspect MicrosoftGraphActivityLogs and MDA Activity Log for calling IPs and accessed resources.',
      'Disable unauthorized apps in App Governance or Entra ID and revoke active OAuth permission grants.'
    ],
    verificationChecklist: [
      'Confirm unused or expired secrets/certificates are removed from legitimate apps.',
      'Verify user consent settings restrict risky unverified apps across the tenant.',
      'Document affected mailboxes or SharePoint sites accessed before disablement.'
    ],
    pitfalls: [
      'Deleting only the OAuth2PermissionGrant while leaving a newly added client secret valid on an app-only service principal allows continued automated access.'
    ],
    faqs: [
      { q: 'Does disabling an app in MDA stop Entra authentication?', a: 'Yes, disabling the app in App Governance disables its underlying Entra enterprise app/service principal sign-in.' },
      { q: 'What licenses include App Governance?', a: 'Check your Defender for Cloud Apps / Microsoft 365 E5 licensing tier for active App Governance entitlement.' },
      { q: 'How does AuditVane help with OAuth alerts?', a: 'AuditVane rule AV-005 flags illicit consent grants and credential additions inside exported Entra JSON logs locally.' }
    ]
  },
  {
    slug: 'mda-impossible-travel-vs-entra-risk',
    layoutVariant: 'reference',
    seoTitle: 'MDA Impossible Travel vs Entra Risk',
    title: 'MDA Impossible Travel vs Entra ID Protection: Reducing False Positives',
    description: 'Compare Defender for Cloud Apps impossible travel alerts with Entra ID Protection risk detections to triage true AiTM hops vs benign VPN bounces.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'MDA impossible travel vs Entra risk',
    mitreId: 'T1078',
    relatedRules: ['AV-009', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'Defender for Cloud Apps impossible travel evaluates IP geolocation hops across cloud app activity logs, whereas Entra ID Protection analyzes token authentication telemetry, anonymous IPs, and leaked credentials. Comparing both signals alongside UserAgent, MFA claims, and device compliance cleanly separates benign corporate VPN switches from true AiTM session hijack.',
    intro: [
      'SOC teams frequently suffer alert fatigue from impossible travel tickets triggered by dual-homed VPN gateways, iCloud Private Relay, or mobile carrier IP reallocation. Conversely, dismissing every impossible travel hit risks missing real Adversary-in-the-Middle token replay.',
      'Correlating MDA activity-layer detections with Entra identity-layer risk telemetry dramatically sharpens triage accuracy.'
    ],
    deepDive: [
      'When an attacker replays a stolen cookie, Entra may show a clean initial MFA event followed by MDA activity from a completely different ASN, OS, and UserAgent (AV-003). Benign VPN bounces almost always retain identical device IDs, browser versions, and registered compliant status.'
    ],
    scenario: [
      'An impossible travel alert triggered for legal.counsel@contoso-demo.invalid jumping between Chicago and Frankfurt inside 12 minutes. Comparing Entra SignInLogs in AuditVane AV-009 showed the second hop carried a missing device ID and scripted UserAgent from 198.51.100.14—confirming true token replay rather than VPN exit routing.'
    ],
    fieldTable: [
      ['Source IP / ASN', 'Network owner for both login/activity hops', 'Jump from corp ISP to VPS/hosting ASN'],
      ['DeviceId / Managed State', 'Entra compliant/joined device status', 'Hop drops from managed to blank/unmanaged'],
      ['UserAgent', 'Browser or HTTP client signature', 'OS or browser abruptly changes between hops'],
      ['MFA / SessionId', 'Whether both hops share one SessionId', 'Identical SessionId across countries = replay'],
      ['RiskLevelDuringSignIn', 'Entra ID Protection severity verdict', 'Corroborates MDA travel alert automatically'],
      ['Subsequent Activity', 'Mail rules, OAuth grants, file bursts', 'Action right after second hop confirms intrusion']
    ],
    comparisonTitle: 'MDA Impossible Travel vs Entra ID Protection',
    comparisonHeaders: ['Dimension', 'MDA Impossible Travel', 'Entra ID Protection'],
    comparisonRows: [
      ['Data Layer', 'Cloud app activity telemetry', 'Token & sign-in telemetry'],
      ['Best Catch', 'Mid-session cookie replay across apps', 'Risky logins, password spray, leaked creds'],
      ['VPN Sensitivity', 'Higher unless corporate IPs tagged', 'Uses broader ML + known-location tuning']
    ],
    jsonTitle: 'Representative Multi-Hop Triage Comparison Object',
    jsonSample: '{\n  "user": "legal.counsel@contoso-demo.invalid",\n  "hop1": { "ip": "192.0.2.30", "managed": true, "ua": "Chrome/131 Windows" },\n  "hop2": { "ip": "198.51.100.14", "managed": false, "ua": "axios/1.7.7 Linux" },\n  "sharedSessionId": true,\n  "verdict": "True positive token replay"\n}',
    jsonWalkthrough: [
      'A shared session identifier spanning a managed Windows laptop and an unmanaged Linux VPS definitively confirms hijacked token replay.',
      'Tag known corporate VPN egress ranges in both MDA and Entra Named Locations to cut routine noise.'
    ],
    commandTitle: 'KQL Cross-Check CloudAppEvents & SigninLogs Hops',
    commandSample: 'SigninLogs\n| where TimeGenerated > ago(24h) and UserPrincipalName == "legal.counsel@contoso-demo.invalid"\n| summarize IPs=make_set(IPAddress), UAs=make_set(UserAgent), Devices=make_set(DeviceDetail.deviceId) by SessionId',
    commandOutputTitle: 'Sample Session Split Comparison',
    commandOutputSample: 'IPs                            UAs                                      Devices\n-----------------------------  ---------------------------------------  -------------------\n["192.0.2.30","198.51.100.14"] ["Chrome/131 Windows","axios/1.7.7..."] ["dev-01",""]',
    triageSteps: [
      'Compare both hops’ IP ASN, managed device status, and UserAgent side by side.',
      'Check if the hops share an Entra SessionId indicating cookie/session replay.',
      'Look for immediate post-hop actions (InboxRules, OAuth grants, mass downloads).',
      'Tag verified corporate proxy/VPN subnets in MDA IP address ranges to prevent recurring false alerts.'
    ],
    verificationChecklist: [
      'Confirm corporate VPN, ZTNA, and office NAT egress ranges are labeled Corporate in MDA.',
      'Verify true-positive hops triggered immediate session revocation and MFA review.',
      'Check Entra SignInLogs non-interactive rows too—replay often appears there first.'
    ],
    pitfalls: [
      'Closing impossible travel alerts solely because MFA succeeded misses AiTM token theft, where attackers inherit the victim’s already-satisfied MFA claim.'
    ],
    faqs: [
      { q: 'Why does MDA sometimes alert when Entra shows no risk?', a: 'MDA watches post-authentication cloud activities, which may capture hijacked session traffic that skipped a fresh interactive login.' },
      { q: 'What reduces VPN false positives fastest?', a: 'Maintain accurate Corporate IP address ranges in MDA and Trusted Named Locations in Entra ID.' },
      { q: 'Does AuditVane flag multi-IP geo-velocity locally?', a: 'Yes, rule AV-009 automatically identifies accounts spanning multiple countries or 3+ external IPs.' }
    ]
  },
  {
    slug: 'mda-mass-download-policy-tuning-guide',
    layoutVariant: 'playbook',
    seoTitle: 'MDA Mass Download Policy Tuning Guide',
    title: 'MDA Mass Download Policy Tuning: Catching Exfil Without Backup Noise',
    description: 'Tune Defender for Cloud Apps mass download policies to catch real SharePoint and OneDrive exfiltration bursts while filtering approved sync services.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'MDA mass download tuning',
    mitreId: 'T1530',
    relatedRules: ['AV-010'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Default Defender for Cloud Apps mass download policies trigger loudly on OneDrive sync clients, backup jobs, and developer builds while missing slower low-and-slow theft. Tune rolling time windows, split interactive browser downloads from background sync operations, exclude validated service accounts, and layer sensitivity-label filters to detect genuine SharePoint and OneDrive exfiltration cleanly.',
    intro: [
      'An untuned mass download rule quickly trains SOC analysts to close every alert unread. One marketing designer syncing a video folder trips the exact same count threshold as an attacker staging legal archives.',
      'Thoughtful policy segmentation restores high signal without blinding defenders to stealthier drip exfiltration.'
    ],
    deepDive: [
      'Create two distinct tiers rather than one blunt rule: a fast burst policy (e.g., 50+ downloads inside 5 minutes on unmanaged/external IPs) and a slower sensitive-label policy targeting Confidential libraries over 24 hours. Pair findings directly with Purview FileDownloaded and FileSyncDownloadedFull logs (AV-010).'
    ],
    scenario: [
      'SOC teams silenced an overly noisy 30-downloads-in-5-minutes MDA rule triggered daily by an approved cloud backup connector. Splitting out backup service identities and adding a separate unmanaged-device policy caught departing user eng.lead@contoso-demo.invalid pulling 42 CAD archives from 203.0.113.73.'
    ],
    fieldTable: [
      ['Activity Type', 'FileDownloaded vs FileSyncDownloadedFull', 'Separate interactive grabs from initial sync'],
      ['Threshold / Window', 'Event count inside sliding time interval', 'Pair tight 5-min burst with 24-hr slow rule'],
      ['Sensitivity Label', 'Confidential / Restricted file tag', 'Lower threshold sharply for labeled IP'],
      ['Device Tag / IP', 'Unmanaged / external vs Corporate Intune', 'Aggressive threshold on non-compliant hosts'],
      ['User Exclusions', 'Approved backup/migration service accounts', 'Never exclude broad human departments'],
      ['Daily Alert Cap', 'Noise guardrail per policy', 'Prevents SIEM ingestion spikes during storms']
    ],
    comparisonTitle: 'Untuned vs Tiered Mass Download Policy',
    comparisonHeaders: ['Design', 'Noise Level', 'Detection Blind Spot'],
    comparisonRows: [
      ['Single 30-file / 5-min Rule', 'Very high (OneDrive sync noise)', 'Misses slow 20-file/hour drip theft'],
      ['Layered Label + Unmanaged Rules', 'Low, analyst-actionable', 'Covers fast bursts & slow labeled theft'],
      ['Global Department Exclusions', 'Low noise', 'Dangerous insider-threat blind spot']
    ],
    jsonTitle: 'Illustrative Tuned Policy Specification',
    jsonSample: '{\n  "policyName": "SP-Exfil-Unmanaged-Sensitive",\n  "operations": ["FileDownloaded", "FileSyncDownloadedFull"],\n  "deviceFilter": "NotCompliantOrUnmanaged",\n  "sensitivityLabel": "Confidential",\n  "threshold": 15,\n  "windowMinutes": 10,\n  "excludeServiceAccounts": ["svc.backup@contoso-demo.invalid"]\n}',
    jsonWalkthrough: [
      'Applying a tight threshold exclusively on unmanaged or non-compliant sessions slashes false positives from corporate OneDrive clients.',
      'Re-validate excluded service accounts quarterly to confirm none were repurposed or compromised.'
    ],
    commandTitle: 'KQL Baseline Normal SharePoint Download Volumes',
    commandSample: 'OfficeActivity\n| where TimeGenerated > ago(30d)\n| where Operation in ("FileDownloaded", "FileSyncDownloadedFull")\n| summarize Downloads=count() by UserId, bin(TimeGenerated, 1h)\n| summarize P95=percentile(Downloads, 95), Max=max(Downloads) by UserId\n| top 15 by P95 desc',
    commandOutputTitle: 'Sample Percentile Baseline Output',
    commandOutputSample: 'UserId                            P95   Max\n--------------------------------  ----  ---\nsvc.backup@contoso-demo.invalid   840   1210\neng.lead@contoso-demo.invalid     18    62',
    triageSteps: [
      'Measure 30-day p95 hourly download baselines per user before setting MDA thresholds.',
      'Split mass download alerts into fast unmanaged bursts and low-and-slow sensitive-label rules.',
      'Exclude strictly verified backup/migration principals—never regular user OUs.',
      'Verify alert triggers cleanly via controlled test downloads and AuditVane AV-010 correlation.'
    ],
    verificationChecklist: [
      'Confirm excluded accounts have separate monitoring for IP/AppId/auth anomalies.',
      'Verify FileSyncDownloadedFull is included alongside FileDownloaded.',
      'Confirm incident response playbooks specify session revocation for high-confidence bursts.'
    ],
    pitfalls: [
      'Filtering out FileSyncDownloadedFull to lower noise blinds defenders to attackers syncing whole SharePoint sites to attacker laptops.'
    ],
    faqs: [
      { q: 'Why does initial OneDrive setup trigger mass downloads?', a: 'A fresh client sync pulls hundreds of files legitimately; distinguishing compliant corporate devices solves most noise.' },
      { q: 'Does MDA detect Graph API downloads too?', a: 'MicrosoftGraphActivityLogs offers complementary request-level coverage when bulk transfers occur directly over /drive APIs.' },
      { q: 'How often should thresholds be reviewed?', a: 'Re-baseline quarterly after major SharePoint migrations or team restructures.' }
    ]
  },
  {
    slug: 'mda-session-control-proxy-audit-logs',
    layoutVariant: 'walkthrough',
    seoTitle: 'MDA Session Control Reverse-Proxy Logs',
    title: 'MDA Session Control Logs: Auditing Blocked Downloads on Unmanaged Devices',
    description: 'Inspect Defender for Cloud Apps Conditional Access App Control proxy logs to verify blocked downloads, cut/paste prevention, and bypass attempts.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'MDA session control logs',
    mitreId: 'T1530',
    relatedRules: ['AV-010', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Conditional Access App Control routes unmanaged browser sessions through Defender for Cloud Apps reverse proxies (mcas.ms) to monitor or block downloads, uploads, printing, and clipboard copies inline. Reviewing CloudAppEvents action verdicts confirms whether sensitive files were stopped cleanly or if attackers switched to thick clients or APIs to bypass browser proxy policies.',
    intro: [
      'Preventing data loss on contractor laptops and personal browsers requires real-time inline enforcement rather than post-hoc alerts. Session Control injects a reverse proxy right after Entra sign-in grants.',
      'Audit logs generated by that proxy prove enforcement worked—and reveal frustrated users or attackers repeatedly probing blocked downloads.'
    ],
    deepDive: [
      'Because Conditional Access App Control intercepts browser traffic only, savvy adversaries hit a Block Download page and immediately pivot to desktop sync clients or Microsoft Graph API scripts. Correlating repeated session-control blocks with subsequent API calls flags active evasion attempts.'
    ],
    scenario: [
      'MDA Session Control blocked 12 PDF download attempts by contractor.hr@contoso-demo.invalid from an unmanaged Mac at 192.0.2.144. Ten minutes later, SignInLogs showed the same user attempting a desktop client sign-in to bypass the browser proxy—caught by reviewing blocked CloudAppEvents alongside Entra telemetry.'
    ],
    fieldTable: [
      ['ActionType', 'Download blocked, Upload blocked, Cut/Copy blocked', 'Repeated blocks show active probing'],
      ['Application', 'Protected SaaS app (SharePoint, Exchange, etc.)', 'Scopes which repository was targeted'],
      ['PolicyName', 'Triggered MDA session policy name', 'Confirms exact control rule enforced'],
      ['UserId', 'Employee or guest inside proxied session', 'Links to Entra SignInLogs session'],
      ['IPAddress', 'Browser client egress IP', 'Matches unmanaged/external session IP'],
      ['IsProxy', 'Indicates Conditional Access App Control routing', 'Blank on non-browser bypass attempts']
    ],
    comparisonTitle: 'MDA Session Control vs Bypass Channels',
    comparisonHeaders: ['Client Path', 'Proxied by mcas.ms?', 'Mitigation Layer'],
    comparisonRows: [
      ['Unmanaged Web Browser', 'Yes (inline block/monitor)', 'MDA Session Policy'],
      ['Thick Desktop Sync Client', 'No (bypasses web proxy)', 'Entra CA block unmanaged clients'],
      ['Direct Graph API Script', 'No (bypasses web proxy)', 'Entra CA + Graph Activity hunting']
    ],
    jsonTitle: 'Sample Session Control Blocked Download Event',
    jsonSample: '{\n  "TimeGenerated": "2026-12-14T14:09:33Z",\n  "ActionType": "File download blocked",\n  "Application": "Microsoft SharePoint Online",\n  "AccountUpn": "contractor.hr@contoso-demo.invalid",\n  "IPAddress": "192.0.2.144",\n  "RawEventData": { "PolicyName": "Block-Downloads-Unmanaged", "FileName": "Benefits_Roster_2026.pdf" }\n}',
    jsonWalkthrough: [
      'Check FileName and PolicyName inside RawEventData to assess sensitivity of files the user attempted to extract.',
      'Follow the same AccountUpn for the next hour inside SignInLogs and Graph logs to confirm no alternate client bypassed the block.'
    ],
    commandTitle: 'KQL Hunt for Repeated Session Control Blocks',
    commandSample: 'CloudAppEvents\n| where TimeGenerated > ago(7d)\n| where ActionType has "blocked"\n| summarize Blocks=count(), Files=make_set(ObjectName, 5) by AccountDisplayName, IPAddress, Application\n| where Blocks >= 5',
    commandOutputTitle: 'Sample Blocked Session Summary',
    commandOutputSample: 'AccountDisplayName  IPAddress      Application                    Blocks\n------------------  -------------  -----------------------------  ------\ncontractor.hr       192.0.2.144    Microsoft SharePoint Online    12',
    triageSteps: [
      'Filter CloudAppEvents for session-policy block events across unmanaged device sessions.',
      'Inspect targeted filenames to gauge business sensitivity of attempted transfers.',
      'Cross-reference Entra SignInLogs for thick-client or mobile-app logins right after blocks.',
      'Verify Conditional Access blocks non-browser clients on unmanaged devices so proxy rules cannot be sidestepped.'
    ],
    verificationChecklist: [
      'Confirm Conditional Access App Control policy targets all relevant SaaS apps, not just SharePoint.',
      'Verify thick clients and Graph CLI apps cannot bypass unmanaged browser blocks.',
      'Confirm legitimate contractors have clear approved workflows to avoid shadow IT uploads.'
    ],
    pitfalls: [
      'Deploying MDA Session Control to block browser downloads without restricting unmanaged desktop sync apps leaves an effortless bypass route open.'
    ],
    faqs: [
      { q: 'Does Session Control inspect mobile native apps?', a: 'No, reverse-proxy session controls govern browser sessions; protect native apps with Intune App Protection Policies.' },
      { q: 'Are proxied sessions slower for users?', a: 'Some latency occurs on large media transfers; scope policies specifically to unmanaged/risky sessions rather than managed corporate workstations.' },
      { q: 'Can admins test session controls safely?', a: 'Yes, start in Monitor-only mode or scope to a pilot security group before enforcing blocks.' }
    ]
  },
  {
    slug: 'mda-cloud-discovery-shadow-it-logs',
    layoutVariant: 'hunting',
    seoTitle: 'MDA Shadow IT Cloud Discovery Forensics',
    title: 'MDA Shadow IT Cloud Discovery: Hunting Unsanctioned Exfil Destinations',
    description: 'Analyze Defender for Cloud Apps Cloud Discovery telemetry to spot unsanctioned file-sharing, AI upload spikes, and shadow SaaS data exfiltration.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'MDA Cloud Discovery shadow IT',
    mitreId: 'T1567',
    relatedRules: ['AV-010'],
    readTime: '6 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Defender for Cloud Apps Cloud Discovery aggregates firewall, proxy, and Defender for Endpoint network logs to surface shadow SaaS apps, risk scores, and upload volumes per user. Hunting large outbound transfers to unsanctioned cloud drives, paste sites, or unapproved AI tools catches exfiltration that leaves zero SharePoint or Exchange audit logs.',
    intro: [
      'Microsoft 365 auditing excels inside your own tenant, yet employees and insiders frequently upload local copies straight to third-party file hosts, personal drives, or generative AI web portals.',
      'Cloud Discovery translates raw egress telemetry into ranked app profiles—revealing exactly which unsanctioned tools absorb corporate upload volume.'
    ],
    deepDive: [
      'Compare Uploaded Bytes vs Downloaded Bytes per user and app: a sharp asymmetric upload surge to a low-risk-score storage provider or newly observed SaaS domain highlights staging far more reliably than raw request counts.'
    ],
    scenario: [
      'Prior to leaving for a competitor, analyst.rd@contoso-demo.invalid pushed 4.6 GB over three nights to an unsanctioned personal cloud drive from workstation 192.0.2.88. Cloud Discovery surfaced the upload anomaly via MDE network integration even though zero external SharePoint sharing links were created.'
    ],
    fieldTable: [
      ['App Name / Domain', 'Discovered SaaS service or web tool', 'Unapproved storage, paste, or AI site'],
      ['Risk Score (1–10)', 'MDA security & compliance rating', 'Scores <= 5 indicate weak posture/controls'],
      ['Tag (Sanctioned/Unsanctioned)', 'Tenant governance approval status', 'High upload to Unsanctioned tag = alert'],
      ['Uploaded Bytes', 'Outbound transfer volume per user', 'Asymmetric spike vs historical baseline'],
      ['Source User / IP', 'Internal endpoint generating traffic', 'Departing staff or suspect compromised host'],
      ['Log Source', 'MDE connector vs firewall log collector', 'Confirms continuous fresh discovery feed']
    ],
    comparisonTitle: 'Cloud Discovery Collection Sources',
    comparisonHeaders: ['Collector', 'Best Coverage', 'Operational Caveat'],
    comparisonRows: [
      ['MDE Network Integration', 'Roaming laptops off-VPN', 'Requires active Defender for Endpoint'],
      ['Firewall / Proxy Log Upload', 'Office egress traffic', 'Misses off-network remote workers'],
      ['SWG / SSE Integration', 'Full decrypted SaaS visibility', 'Depends on TLS inspection coverage']
    ],
    jsonTitle: 'Sample Cloud Discovery Anomaly Summary',
    jsonSample: '{\n  "date": "2026-12-15",\n  "user": "analyst.rd@contoso-demo.invalid",\n  "sourceIp": "192.0.2.88",\n  "app": "ExamplePersonalCloud",\n  "riskScore": 4,\n  "tag": "Unsanctioned",\n  "uploadedMB": 4620,\n  "downloadedMB": 18\n}',
    jsonWalkthrough: [
      'Notice the upload-to-download ratio (4620 MB vs 18 MB)—one-way high uploads pinpoint staging or exfiltration.',
      'Cross-reference the same user in Purview FileDownloaded logs over the prior 7 days to trace where the files originated.'
    ],
    commandTitle: 'KQL Hunt for Large Uploads via MDE Network Logs',
    commandSample: 'DeviceNetworkEvents\n| where TimeGenerated > ago(7d)\n| where RemoteUrl has_any ("dropbox", "mega.nz", "wetransfer", "anonfiles")\n| summarize Connections=count() by InitiatingProcessAccountUpn, DeviceName, RemoteUrl\n| where Connections >= 20',
    commandOutputTitle: 'Sample Shadow Upload Indicator',
    commandOutputSample: 'InitiatingProcessAccountUpn         DeviceName   RemoteUrl       Connections\n----------------------------------  -----------  --------------  -----------\nanalyst.rd@contoso-demo.invalid     RD-LAPTOP-9  mega.nz         48',
    triageSteps: [
      'Open MDA Cloud Discovery and sort Discovered Apps by Uploaded Bytes filtered to Unsanctioned/Unreviewed.',
      'Investigate users showing sudden multi-gigabyte outbound upload spikes.',
      'Pivot back to Purview SharePoint/OneDrive logs (AV-010) to identify source files touched beforehand.',
      'Mark risky destinations Unsanctioned to enforce MDE network blocking where deployed.'
    ],
    verificationChecklist: [
      'Confirm log collectors report fresh data across both office firewalls and remote MDE endpoints.',
      'Verify approved corporate storage alternatives are documented and tagged Sanctioned.',
      'Check whether uploaded data triggered endpoint DLP alerts concurrently.'
    ],
    pitfalls: [
      'Relying only on on-prem firewall logs blinds Cloud Discovery to remote employees uploading from home networks outside VPN.'
    ],
    faqs: [
      { q: 'Does marking an app Unsanctioned block it automatically?', a: 'When integrated with Defender for Endpoint network protection, unsanctioned tags trigger endpoint-level domain blocks.' },
      { q: 'Can Cloud Discovery detect unapproved GenAI tools?', a: 'Yes, MDA classifies hundreds of generative AI web apps with compliance and data-handling risk scores.' },
      { q: 'How far back does Cloud Discovery retain data?', a: 'Retention follows your MDA tenant window (typically up to 90 days in Discovery views); forward key alerts to SIEM.' }
    ]
  },
  {
    slug: 'mda-office365-app-connector-health',
    layoutVariant: 'reference',
    seoTitle: 'MDA App Connector Office 365 Health',
    title: 'MDA Office 365 App Connector Health: Preventing Silent Detection Blind Spots',
    description: 'Monitor Defender for Cloud Apps Office 365 connector status, throttling, and token expiry errors to stop silent alert outages and log gaps.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'MDA Office 365 connector health',
    mitreId: 'T1562',
    relatedRules: ['AV-012'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'When the Microsoft 365 app connector inside Defender for Cloud Apps drops into Disconnected, Pending, or throttled error states, activity ingestion halts—silently disabling impossible travel, mass download, and inbox rule policies. Monitoring connector health timestamps and admin disconnection events prevents attackers from exploiting prolonged detection blind spots.',
    intro: [
      'Security teams treat SIEM silence as good news until an incident reveals a dead ingestion pipeline. In Defender for Cloud Apps, an expired credential, revoked consent, or manual disconnect quietly stops pulling Office 365 events.',
      'Treating connector health checks as core detection engineering ensures every downstream MDA policy stays alive.'
    ],
    deepDive: [
      'Verify both status badges (Connected vs Error) and actual Last Activity Timestamp latency—occasionally a connector displays green while ingestion lags hours behind due to Microsoft Graph/Management API throttling.'
    ],
    scenario: [
      'During an incident retrospective, responders realized MDA missed an entire week of suspicious SharePoint shares because an admin disabled the Office 365 connector during troubleshooting. Reviewing connector health alerts now guarantees zero unmonitored multi-day outages.'
    ],
    fieldTable: [
      ['Connector Status', 'Connected, Pending, Error, Disconnected', 'Anything other than Connected halts feeds'],
      ['Last Data Received', 'Timestamp of newest ingested event', 'Lag exceeding 2–4 hours warns of silent stall'],
      ['API Error / Throttle Code', 'Permission revoked or HTTP 429 backoff', 'Shows expired secret or exhausted quota'],
      ['Modifying Admin', 'Identity pausing or deleting connector', 'Correlate with AV-012 tampering checks'],
      ['Enabled Workloads', 'Exchange, SharePoint, OneDrive, Teams', 'Missing checkbox silently drops one workload'],
      ['Activity Policy Count', 'Downstream rules relying on connector', 'Measures blast radius of ingestion drop']
    ],
    comparisonTitle: 'Healthy vs Degraded MDA Connector Signals',
    comparisonHeaders: ['Metric', 'Healthy State', 'Blind-Spot Risk State'],
    comparisonRows: [
      ['Status Badge', 'Connected (Green)', 'Disconnected / Error / Pending'],
      ['Event Lag', 'Minutes to ~1 hour', 'Flatline > 3 hours during workdays'],
      ['Daily Event Volume', 'Matches weekday baseline', 'Sudden drop > 50% vs prior week']
    ],
    jsonTitle: 'Illustrative Connector Health Check Alert Payload',
    jsonSample: '{\n  "checkTime": "2026-12-16T08:00:00Z",\n  "connector": "Microsoft 365",\n  "status": "Connected",\n  "lastEventReceived": "2026-12-15T19:14:22Z",\n  "lagMinutes": 766,\n  "verdict": "Silent ingestion stall detected"\n}',
    jsonWalkthrough: [
      'Monitoring raw lagMinutes catches stalled feeds even when UI badges still report Connected.',
      'Pair lag monitoring with SIEM heartbeat rules on CloudAppEvents.'
    ],
    commandTitle: 'KQL Heartbeat Alert for Stalled CloudAppEvents Feed',
    commandSample: 'CloudAppEvents\n| summarize LastEvent=max(TimeGenerated), EventsLast2h=countif(TimeGenerated > ago(2h))\n| extend LagMinutes=datetime_diff("minute", now(), LastEvent)\n| where LagMinutes > 180 or EventsLast2h == 0',
    commandOutputTitle: 'Sample Dead-Man Switch Output',
    commandOutputSample: 'LastEvent             EventsLast2h  LagMinutes\n--------------------  ------------  ----------\n2026-12-15T19:14:22Z  0             766',
    triageSteps: [
      'Run automated SIEM heartbeat queries verifying fresh CloudAppEvents volume every hour.',
      'Open MDA Settings > App connectors to inspect error codes or disconnected workloads.',
      'Audit Entra AuditLogs and Purview UAL for any admin modifying connector permissions or disabling auditing.',
      'Backfill gap analysis using direct Purview UAL exports into AuditVane for any outage window.'
    ],
    verificationChecklist: [
      'Confirm Exchange, SharePoint, OneDrive, and Teams checkboxes remain enabled inside the connector.',
      'Verify an alert fires automatically if ingestion stalls past 3 hours.',
      'Confirm raw Purview UAL remains independently accessible during MDA maintenance.'
    ],
    pitfalls: [
      'Relying exclusively on connector status banners misses silent ingestion stalls where UI status stays green despite zero fresh rows arriving.'
    ],
    faqs: [
      { q: 'Does disabling the MDA connector disable Purview UAL?', a: 'No, Purview continues recording independently; only MDA correlation and alerting stop until reconnected.' },
      { q: 'Can attackers tamper with MDA connectors?', a: 'Yes, compromised Security or Global Administrators can remove or disconnect app connectors to blind detections.' },
      { q: 'Why use a SIEM dead-man switch?', a: 'Zero-event alerting reliably catches silent breakages faster than waiting for periodic manual portal checks.' }
    ]
  },
  {
    slug: 'm365-external-sharing-setting-drift',
    layoutVariant: 'playbook',
    seoTitle: 'M365 Org External Sharing Setting Drift',
    title: 'M365 External Sharing Drift: Auditing SharePoint, Teams & OneDrive Changes',
    description: 'Detect tenant-level external sharing drift via CompanySharePolicy, Set-SPOTenant, and Teams federation audit logs before anonymous leaks spread.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'M365 external sharing drift',
    mitreId: 'T1562',
    relatedRules: ['AV-010', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'One tenant-level change loosening SharePoint SharingCapability, OneDrive anonymous links, or Teams external federation instantly exposes every site or user beneath it. Monitor Set-SPOTenant, Set-SPOSite, CompanySharingPolicy, and Teams federation updates in Purview UAL to halt silent external-sharing drift before bulk anonymous links appear.',
    intro: [
      'Security teams spend months locking down anonymous links site by site, yet a single admin toggle inside SharePoint or Teams Admin Center can reverse that posture globally in seconds.',
      'Continuous auditing of org-level sharing settings catches both compromised admin weakening and well-meaning convenience changes.'
    ],
    deepDive: [
      'Prioritize three high-impact layers: SharePoint tenant SharingCapability (turning on ExternalUserAndGuestSharing), per-site overrides opening confidential libraries to Anyone links, and Teams external access allowing unmanaged domains or trial tenants to chat with staff.'
    ],
    scenario: [
      'An overnight audit caught Set-SPOTenant executed by sp.admin@contoso-demo.invalid from 198.51.100.99 changing anonymous link expiration from 14 days to never. Pairing that event with AV-010 anonymous-link monitoring prevented persistent public URLs from remaining alive across vendor sites.'
    ],
    fieldTable: [
      ['Operation', 'Set-SPOTenant, Set-SPOSite, SharingPolicyChanged', 'Any loosening of external link permissions'],
      ['SharingCapability', 'Disabled, ExistingExternal, ExternalAndGuest', 'Jump toward ExternalUserAndGuestSharing'],
      ['DefaultSharingLinkType', 'Direct, Internal, AnonymousAccess', 'Flip to AnonymousAccess tenant-wide'],
      ['ExternalDomainLists', 'Allowed or blocked partner domains', 'Blank allowlist opens federation to all domains'],
      ['UserId', 'Admin submitting setting change', 'Verify against change ticket & PIM logs'],
      ['ClientIP', 'Origin IP of admin change', 'Flag non-PAW or unusual ASN']
    ],
    comparisonTitle: 'Key M365 External Sharing Drift Targets',
    comparisonHeaders: ['Workload', 'Critical Setting', 'Primary Audit Clue'],
    comparisonRows: [
      ['SharePoint / OneDrive', 'SharingCapability & Anyone expiry', 'Set-SPOTenant / CompanySharingPolicy'],
      ['Microsoft Teams', 'External Access (federation)', 'TenantFederationConfiguration update'],
      ['Exchange Online', 'RemoteDomain / AutoForwarding', 'Set-RemoteDomain / SpamPolicy (AV-008)']
    ],
    jsonTitle: 'Sample SharePoint Tenant Sharing Drift Event',
    jsonSample: '{\n  "CreationTime": "2026-12-17T21:30:11Z",\n  "Operation": "CompanySharingPolicyChanged",\n  "Workload": "SharePoint",\n  "UserId": "sp.admin@contoso-demo.invalid",\n  "ClientIP": "198.51.100.99",\n  "NewValue": "ExternalUserAndGuestSharing",\n  "OldValue": "ExistingExternalUserSharingOnly"\n}',
    jsonWalkthrough: [
      'Tracking OldValue vs NewValue isolates loosening changes immediately from stricter hardening updates.',
      'Check AnonymousLinkCreated events right after any sharing relaxation.'
    ],
    commandTitle: 'KQL Hunt for SharePoint & Teams Sharing Policy Drift',
    commandSample: 'OfficeActivity\n| where TimeGenerated > ago(30d)\n| where Operation has_any ("SharingPolicy", "Set-SPOTenant", "Set-SPOSite", "Federation")\n| project TimeGenerated, UserId, Workload, Operation, ClientIP, OfficeObjectId',
    commandOutputTitle: 'Sample Drift Output',
    commandOutputSample: 'TimeGenerated         UserId                          Workload    Operation                    ClientIP\n--------------------  ------------------------------  ----------  ---------------------------  --------------\n2026-12-17T21:30:11Z  sp.admin@contoso-demo.invalid   SharePoint  CompanySharingPolicyChanged  198.51.100.99',
    triageSteps: [
      'Search Purview UAL for SharePoint, OneDrive, and Teams sharing-setting mutations.',
      'Verify every loosening change matches an approved security exception ticket.',
      'Enumerate any Anyone links created while the relaxed setting stayed active (AV-010).',
      'Revert unauthorized tenant toggles and tighten Admin Center RBAC / PIM controls.'
    ],
    verificationChecklist: [
      'Confirm SharePoint Anyone links enforce strict expiration days and view-only defaults where used.',
      'Verify Teams external access restricts unapproved trial or consumer tenants.',
      'Confirm baseline M365 configuration snapshots run nightly for drift diffs.'
    ],
    pitfalls: [
      'Hardening a SharePoint site once without alerting on Set-SPOSite lets site admins quietly re-enable external links months later.'
    ],
    faqs: [
      { q: 'Does Purview track Teams external federation changes?', a: 'Yes, Teams admin configuration updates flow into Purview UAL alongside SharePoint tenant mutations.' },
      { q: 'Should OneDrive sharing be stricter than SharePoint?', a: 'Generally yes—preventing anonymous OneDrive links limits accidental leaks from personal working folders.' },
      { q: 'How does AuditVane connect to this?', a: 'AuditVane rule AV-010 flags AnonymousLinkCreated and SharingSet events produced after tenant drift occurs.' }
    ]
  },
  {
    slug: 'graph-activity-me-messages-scraping',
    layoutVariant: 'hunting',
    seoTitle: 'Graph GET /me/messages Scraping Hunt',
    title: 'Graph GET /me/messages Scraping: Detecting Automated Mailbox Collection',
    description: 'Hunt automated mailbox scraping in MicrosoftGraphActivityLogs by inspecting /me/messages, /users/*/messages, $search queries, and scripted UserAgents.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Graph me messages scraping',
    mitreId: 'T1114',
    relatedRules: ['AV-007', 'AV-003'],
    readTime: '7 min read',
    published: '2026-12-18',
    updated: '2026-12-20',
    directAnswer: 'Attackers armed with stolen tokens or OAuth Mail.Read grants scrape entire Exchange mailboxes silently through Microsoft Graph GET /me/messages or /users/{id}/messages requests—often using $search, $filter, and attachments endpoints. Hunt MicrosoftGraphActivityLogs for rapid pagination, scripted UserAgents, and sensitive keyword queries to uncover automated BEC collection quickly.',
    intro: [
      'Interactive Outlook browsing creates obvious clicks and inbox activity, whereas automated Graph API scraping extracts hundreds of vendor threads, PDF invoices, and reset codes in seconds with minimal UI footprint.',
      'Analyzing MicrosoftGraphActivityLogs exposes exact HTTP paths, query parameters, and calling clients right down to each paginated page fetched.'
    ],
    deepDive: [
      'Look specifically for $top, $skip, @odata.nextLink bursts, /attachments downloads, and $search strings containing invoice, wire, bank, or password (mirroring AV-007 Exchange keywords). App-only service principals accessing dozens of /users/*/messages paths signify broad tenant-wide mailbox harvesting.'
    ],
    scenario: [
      'After an OAuth token grant on exec.ops@contoso-demo.invalid, MicrosoftGraphActivityLogs logged 310 GET /v1.0/me/messages and /attachments requests within four minutes from 203.0.113.249 using a Go HTTP client (AV-003). Query parameters contained $search="wire" and $top=50, proving targeted financial collection.'
    ],
    fieldTable: [
      ['RequestUri', 'Exact Graph endpoint plus query string', 'Contains /messages, /attachments, $search'],
      ['ResponseStatusCode', 'HTTP verdict returned by Graph', '200 bursts confirm mail content returned'],
      ['UserAgent', 'Calling client library signature', 'Matches scripted tools flagged by AV-003'],
      ['AppId / Scopes', 'App identity and Mail.Read scope', 'Unexpected CLI or unverified OAuth app'],
      ['IPAddress', 'Egress IP issuing Graph HTTP GETs', 'VPS, proxy, or Tor exit outside corporate ASN'],
      ['SignInActivityId', 'Session join key to Entra SignInLogs', 'Links scraping straight to compromised token']
    ],
    comparisonTitle: 'Exchange MailItemsAccessed vs Graph Activity',
    comparisonHeaders: ['Dimension', 'Purview MailItemsAccessed', 'MicrosoftGraphActivityLogs'],
    comparisonRows: [
      ['Shows Message IDs', 'Yes (InternetMessageId)', 'Usually mailbox/folder URI path'],
      ['Shows $search Keyword', 'No (separate SearchQuery event)', 'Often visible inline inside RequestUri'],
      ['Shows Calling App & UA', 'Limited AppAccessContext', 'Full AppId, Scopes, and exact UserAgent']
    ],
    jsonTitle: 'Representative Graph Mailbox Scraping Request',
    jsonSample: '{\n  "TimeGenerated": "2026-12-18T09:12:44Z",\n  "RequestMethod": "GET",\n  "RequestUri": "https://graph.microsoft.com/v1.0/me/messages?$search=\\"wire\\"\\u0026$top=50",\n  "ResponseStatusCode": 200,\n  "IPAddress": "203.0.113.249",\n  "UserAgent": "Go-http-client/2.0",\n  "AppId": "00000000-0000-4000-8000-000000001201",\n  "Scopes": "Mail.Read"\n}',
    jsonWalkthrough: [
      'Inline $search parameters capture attacker reconnaissance intent immediately inside a single log row.',
      'Combine Graph hits with Exchange MailItemsAccessed to list exact InternetMessageId items exposed.'
    ],
    commandTitle: 'KQL Hunt for Automated Graph Mailbox Scraping',
    commandSample: 'MicrosoftGraphActivityLogs\n| where TimeGenerated > ago(7d)\n| where RequestMethod == "GET" and ResponseStatusCode == 200\n| where RequestUri has_any ("/messages", "/mailFolders", "/attachments")\n| summarize Calls=count(), UniqueUris=dcount(RequestUri) by AppId, UserId, IPAddress, UserAgent\n| where Calls >= 40',
    commandOutputTitle: 'Sample Scraping Detection Row',
    commandOutputSample: 'IPAddress      UserAgent          Calls  UniqueUris\n-------------  -----------------  -----  ----------\n203.0.113.249  Go-http-client/2.0 310    42',
    triageSteps: [
      'Query MicrosoftGraphActivityLogs for high-volume GET /messages and /attachments bursts.',
      'Inspect UserAgent, IPAddress, and AppId to distinguish approved mail connectors from rogue scripts.',
      'Decode URL-encoded $search and $filter clauses to reveal targeted BEC topics.',
      'Revoke the underlying OAuth grant or user session and cross-check MailItemsAccessed for affected message IDs.'
    ],
    verificationChecklist: [
      'Confirm whether ResponseStatusCode 200 covered attachments containing invoices or credentials.',
      'Verify any compromised AppId or service principal secret was disabled and rotated.',
      'Confirm Exchange Online Application Access Policies or RBAC for Applications restrict broad Mail.Read apps.'
    ],
    pitfalls: [
      'Relying only on MailItemsAccessed misses exact OData search terms and non-standard UserAgents cleanly visible in MicrosoftGraphActivityLogs.'
    ],
    faqs: [
      { q: 'Does Exchange throttling block Graph scraping?', a: 'HTTP 429 limits speed, yet attackers still extract hundreds of messages before triggering hard blocks.' },
      { q: 'Can admins restrict app-only Mail.Read to specific mailboxes?', a: 'Yes, Exchange Online RBAC for Applications lets admins scope mail API apps strictly to approved mailboxes.' },
      { q: 'Does AuditVane detect related UA and search lures?', a: 'Yes, AV-003 catches programmatic UserAgents and AV-007 flags financial/credential mailbox search patterns.' }
    ]
  },
  {
    slug: 'graph-activity-sites-drive-exfil-hunt',
    layoutVariant: 'walkthrough',
    seoTitle: 'Graph /sites & /drive Exfil API Hunting',
    title: 'Graph /sites & /drive Exfiltration Hunting: Catching Silent File Enumeration',
    description: 'Detect SharePoint and OneDrive exfiltration via Microsoft Graph /sites, /drives, and /content requests inside MicrosoftGraphActivityLogs.',
    pillar: 'power-platform-intune',
    pillarLabel: 'Power Platform, Intune & Copilot',
    primaryKeyword: 'Graph sites drive exfil hunt',
    mitreId: 'T1530',
    relatedRules: ['AV-010', 'AV-003'],
    readTime: '7 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'Attackers bypass SharePoint web-UI download controls by querying Microsoft Graph /sites, /drives, /children, and /content endpoints directly via OAuth tokens or CLI tools. Hunt MicrosoftGraphActivityLogs for rapid site enumeration, search calls, and high-volume /content GET bursts to catch scripted SharePoint and OneDrive exfiltration early.',
    intro: [
      'Conditional Access App Control proxies protect browser downloads, yet scripts holding Files.Read.All hit Microsoft Graph APIs straight over HTTPS—never loading a web page or browser session cookie.',
      'Monitoring /sites and /drive paths inside MicrosoftGraphActivityLogs gives defenders request-level visibility into scripted document harvesting.'
    ],
    deepDive: [
      'Watch the classic two-phase Graph pattern: first discovery (/sites?search=*, /drives, /root/search), then extraction (/items/{id}/content returning HTTP 200 or 302 download redirects). App-only service principals issuing those sequences against executive sites warrant immediate containment.'
    ],
    scenario: [
      'A compromised app integration credential hit MicrosoftGraphActivityLogs from 198.51.100.251, issuing 18 /sites?search=finance calls followed by 142 /items/*/content requests over nine minutes with a python-requests UserAgent. Catching the discovery-to-content burst stopped full SharePoint mirroring.'
    ],
    fieldTable: [
      ['RequestUri', 'Graph /sites, /drives, /children, /content', 'Discovery followed quickly by /content GETs'],
      ['ResponseStatusCode', '200 or 302 download redirect verdict', '302 returns pre-authenticated download URL'],
      ['AppId / ServicePrincipalId', 'OAuth client issuing file calls', 'Unexpected app or CLI tool GUID'],
      ['UserAgent', 'HTTP client signature on requests', 'Matches scripted tools flagged by AV-003'],
      ['IPAddress', 'Source IP of API enumeration', 'External VPS or non-corporate ASN'],
      ['Scopes / Roles', 'Files.Read.All or Sites.Read.All', 'Broad tenant-wide read permission abuse']
    ],
    comparisonTitle: 'Graph File API Exfil Phases',
    comparisonHeaders: ['Phase', 'Graph URI Pattern', 'Security Meaning'],
    comparisonRows: [
      ['1. Site Discovery', '/sites?search=* or /sites/{id}/drives', 'Mapping high-value libraries'],
      ['2. Content Indexing', '/drive/root/search(q=...) or /children', 'Locating sensitive filenames/keywords'],
      ['3. File Extraction', '/items/{id}/content (HTTP 200/302)', 'Actual payload download initiated']
    ],
    jsonTitle: 'Representative Graph /drive Content Download Event',
    jsonSample: '{\n  "TimeGenerated": "2026-12-19T10:33:18Z",\n  "RequestMethod": "GET",\n  "RequestUri": "https://graph.microsoft.com/v1.0/drives/b!demo/items/01DEMOITEM/content",\n  "ResponseStatusCode": 302,\n  "AppId": "00000000-0000-4000-8000-000000001215",\n  "IPAddress": "198.51.100.251",\n  "UserAgent": "python-requests/2.32",\n  "Roles": "Sites.Read.All"\n}',
    jsonWalkthrough: [
      'A 302 response on /content is critical—Microsoft Graph redirects clients directly to a short-lived SharePoint download URL, so filtering only for status 200 misses real downloads.',
      'Correlate AppId and Roles with SharePoint FileDownloaded records to map exact document names retrieved.'
    ],
    commandTitle: 'KQL Hunt for Graph /sites & /drive Extraction Bursts',
    commandSample: 'MicrosoftGraphActivityLogs\n| where TimeGenerated > ago(7d)\n| where RequestMethod == "GET" and ResponseStatusCode in (200, 302)\n| where RequestUri has_any ("/sites/", "/drives/", "/drive/root", "/content")\n| summarize Calls=count(), Downloads=countif(RequestUri has "/content") by AppId, IPAddress, UserAgent\n| where Downloads >= 20 or Calls >= 80',
    commandOutputTitle: 'Sample Graph File Exfil Output',
    commandOutputSample: 'IPAddress       UserAgent             Calls  Downloads\n--------------  --------------------  -----  ---------\n198.51.100.251  python-requests/2.32  160    142',
    triageSteps: [
      'Query MicrosoftGraphActivityLogs including BOTH status 200 and 302 for /sites, /drives, and /content paths.',
      'Identify AppId values using broad Roles such as Sites.Read.All or Files.Read.All.',
      'Cross-reference timestamps against SharePoint Purview FileDownloaded events (AV-010) to recover filenames.',
      'Disable compromised app credentials and transition broad tenant apps toward Sites.Selected scoping.'
    ],
    verificationChecklist: [
      'Confirm KQL detections capture HTTP 302 responses on /content download redirects.',
      'Verify enterprise apps replace Sites.Read.All with least-privilege Sites.Selected grants.',
      'Confirm compromised OAuth tokens and secrets were revoked in Entra ID.'
    ],
    pitfalls: [
      'Filtering MicrosoftGraphActivityLogs solely for ResponseStatusCode == 200 misses /content downloads that return HTTP 302 temporary storage URLs.'
    ],
    faqs: [
      { q: 'Why do Graph /content downloads return HTTP 302?', a: 'Graph redirects authorized callers directly to a short-lived pre-authenticated storage endpoint to serve the binary efficiently.' },
      { q: 'How do teams limit app blast radius on SharePoint?', a: 'Adopt Sites.Selected instead of tenant-wide Sites.Read.All so apps access only explicitly authorized libraries.' },
      { q: 'Does Purview UAL log Graph file downloads?', a: 'SharePoint FileDownloaded records often accompany Graph /content pulls, making cross-correlation between both logs essential.' }
    ]
  }
];

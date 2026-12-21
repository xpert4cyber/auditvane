export const PILLAR_8_B = [
  {
    slug: 'kql-summarize-arg-max-m365-hunting',
    layoutVariant: 'reference',
    seoTitle: 'summarize arg_max for Latest State KQL',
    title: 'Deduplicating M365 and Sentinel Logs with summarize arg_max in KQL',
    description: 'Use KQL summarize arg_max and arg_min properly to retrieve latest incident state, deduplicate AADRiskyUsers, and prevent inflated M365 metrics.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'KQL summarize arg_max',
    mitreId: 'TA0006',
    relatedRules: ['AV-006', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'In KQL, summarize arg_max(TimeGenerated, *) returns the complete latest row per group key—solving duplicate append-only updates across SecurityIncident, AlertInfo, AADRiskyUsers, and EmailEvents. Use arg_max when computing current status or KPIs, and arg_min when isolating the earliest initial-access timestamp per compromised account or campaign identifier.',
    intro: [
      'Cloud SIEM and XDR tables are immutable append-only streams. Every time an incident owner updates, a risky user is remediated, or an alert severity climbs, the platform appends another snapshot row carrying the same identifier.',
      'Counting or summing those tables directly skews SLA reports and inflates alert queues. Mastering summarize arg_max and arg_min eliminates duplicate history cleanly in a single line of KQL.'
    ],
    deepDive: [
      'Passing wildcard (*) to arg_max(TimeGenerated, *) keeps all columns from the winning latest row—convenient for exploratory hunting—yet projecting only needed columns (arg_max(TimeGenerated, Status, Severity)) lowers memory footprint sharply on high-volume Sentinel workspaces.',
      'Watch out for identical timestamps (ties): if two state rows share millisecond-identical TimeGenerated values, KQL picks one arbitrarily unless you add a deterministic secondary sort or inspect tie-breaking metadata.'
    ],
    scenario: [
      'A dashboard at contoso-demo.invalid reports 47 active High-risk users even after IT cleared 32 accounts. Switching the query from raw AADRiskyUsers filtering to summarize arg_max(TimeGenerated, *) by UserId immediately removes stale atRisk rows, surfacing the exact 15 users still requiring containment.'
    ],
    fieldTable: [
      ['arg_max(expr, *)', 'Selects full row holding maximum value of expr', 'Deduplicates SecurityIncident, AlertInfo, AADRiskyUsers'],
      ['arg_min(expr, *)', 'Selects full row holding minimum value of expr', 'Finds earliest login or patient-zero message time'],
      ['by EntityKey', 'Grouping dimension (IncidentNumber, UserId, AlertId)', 'Choose truly immutable ID rather than mutable display name'],
      ['arg_max_TimeGenerated', 'Output column returned when not aliased', 'Reference cleanly or alias via LatestTime = arg_max(...)'],
      ['Column projection list', 'Explicit columns instead of * inside arg_max', 'Cuts memory cost dramatically on busy tables']
    ],
    comparisonTitle: 'Choosing arg_max vs. arg_min vs. distinct in M365 Hunting',
    comparisonHeaders: ['KQL Pattern', 'Result Returned', 'Best M365 / Sentinel Use Case'],
    comparisonRows: [
      ['summarize arg_max(TimeGenerated, *)', 'Most recent complete snapshot row', 'Current SecurityIncident status or AADRiskyUsers state'],
      ['summarize arg_min(TimeGenerated, *)', 'Earliest recorded row per key', 'First-seen IP, patient-zero email, or initial breach hop'],
      ['distinct Column', 'Unique values without row context', 'Simple IOC list export where timestamps are unneeded']
    ],
    jsonTitle: 'Before/After State Row Deduplication Example',
    jsonSample: '{\n  "Entity": "user-12345 (alex@contoso-demo.invalid)",\n  "RowsEvaluated": 3,\n  "History": [\n    { "TimeGenerated": "2026-12-06T08:00:00Z", "RiskState": "atRisk" },\n    { "TimeGenerated": "2026-12-06T09:15:00Z", "RiskState": "remediated" }\n  ],\n  "WinningArgMaxRow": { "TimeGenerated": "2026-12-06T09:15:00Z", "RiskState": "remediated" }\n}',
    jsonWalkthrough: [
      'A naive where RiskState == "atRisk" matches the 08:00 row falsely even though alex@contoso-demo.invalid was remediated at 09:15.',
      'Running summarize arg_max(TimeGenerated, *) by UserId first guarantees the subsequent where RiskState == "atRisk" evaluates only current reality.'
    ],
    commandTitle: 'KQL Query: Current Open Risky Users & Latest Incident Status',
    commandSample: 'AADRiskyUsers\n| where TimeGenerated >= ago(30d)\n| summarize arg_max(TimeGenerated, RiskState, RiskLevel, RiskDetail, UserPrincipalName) by UserId\n| where RiskState == "atRisk"\n| project TimeGenerated, UserPrincipalName, RiskLevel, RiskState, RiskDetail\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'TimeGenerated        UserPrincipalName          RiskLevel RiskState RiskDetail\n-------------------- -------------------------- --------- --------- ----------\n2026-12-06T10:12:00Z ops.lead@contoso-demo.invalid high   atRisk    none',
    triageSteps: [
      'Identify append-only tables carrying mutable state (SecurityIncident, AlertInfo, AADRiskyUsers).',
      'Always place summarize arg_max(Timestamp/TimeGenerated, ...) BEFORE filtering on mutable fields like Status or RiskState.',
      'List explicit column names instead of * when deploying scheduled rules across large multi-GB workspaces.',
      'Cross-verify final open user counts against AuditVane or Entra portal exports.'
    ],
    verificationChecklist: [
      'Row counts after arg_max match portal unique IncidentNumber or UserId totals identically.',
      'No where RiskState == "atRisk" filter runs prior to arg_max deduplication.',
      'Scheduled analytics rules use explicit column projections inside arg_max to avoid memory throttling.'
    ],
    pitfalls: [
      'Putting where Status == "New" before arg_max returns every incident that was ever New—even closed ones—breaking deduplication logic completely.',
      'Lookback windows shorter than an incident lifetime hide older updates; widen TimeGenerated to at least 30 days for AADRiskyUsers and SecurityIncident dashboards.'
    ],
    faqs: [
      { q: 'Does arg_max work with Defender Timestamp columns too?', a: 'Yes, simply pass Timestamp instead of TimeGenerated when querying Defender XDR tables like AlertInfo or EmailEvents.' },
      { q: 'Why does arg_max return faster with explicit column names?', a: 'Carrying only 3-4 needed columns through shuffle memory avoids serializing multi-kilobyte JSON blobs such as ExtendedProperties or Entities.' },
      { q: 'When should I use arg_min instead?', a: 'Use arg_min to locate the earliest click, initial phishing delivery, or first-ever sign-in from a suspicious IP address.' }
    ],
    relatedSlugs: ['sentinel-aadriskyusers-userriskevents-kql', 'sentinel-securityincident-soc-kpis-kql', 'defender-alertinfo-alertevidence-kql']
  },
  {
    slug: 'kql-make-set-make-list-actor-pivoting',
    layoutVariant: 'playbook',
    seoTitle: 'make_set & make_list Actor Pivoting KQL',
    title: 'Actor Pivoting and Blast-Radius Mapping with make_set and make_list KQL',
    description: 'Collapse sprawling M365 logs into compact per-actor attack profiles using KQL make_set, make_list, and dcount for faster BEC and spray triage.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'KQL make_set make_list',
    mitreId: 'TA0006',
    relatedRules: ['AV-003', 'AV-007', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-06',
    updated: '2026-12-08',
    directAnswer: 'Use make_set() in KQL to assemble deduplicated arrays of targeted users, IPs, apps, or UserAgents per actor—and make_list() when chronological sequence or repeat frequency matters. Pairing both with dcount() compresses thousands of noisy SigninLogs or OfficeActivity rows into readable one-line blast-radius profiles during fast-moving incident response.',
    intro: [
      'Scrolling through 4,000 raw sign-in rows during a live password spray or BEC intrusion wastes precious containment minutes. Analysts need one consolidated line per attacker IP answering which accounts were hit, which apps were targeted, and which outcomes succeeded.',
      'KQL aggregation builders make_set and make_list turn raw event floods into compact structured summaries ready for analyst triage, Sentinel incident comments, and executive reports.'
    ],
    deepDive: [
      'Remember the default array cap of 128 elements inside make_set and make_list. Raising it explicitly (e.g., make_set(AccountUpn, 500)) captures wider spray campaigns while preventing silent truncation—or better yet, pair a capped sample set (25) with exact dcount() counts.',
      'When order of events matters—such as tracing InboxRule creation followed by HardDelete—sort rows with order by Timestamp asc prior to calling make_list(Operation) so sequence reads top-to-bottom naturally.'
    ],
    scenario: [
      'During a morning triage at contoso-demo.invalid, an analyst pivots on 198.51.100.73 across SigninLogs using make_set(UserPrincipalName, 25) and make_set(ResultType, 10). One single summary row reveals 61 targeted accounts, 3 apps probed, and one successful ResultType "0" login, guiding surgical containment in under 30 seconds.'
    ],
    fieldTable: [
      ['make_set(col, limit)', 'Deduplicated dynamic array of unique values', 'Ideal for impacted users, IPs, apps, and domains'],
      ['make_list(col, limit)', 'Ordered array retaining duplicates', 'Preserves exact operation sequence or retry counts'],
      ['dcount(col)', 'Approximate distinct count (fast at scale)', 'Measures true blast radius beyond array cap'],
      ['array_length(set)', 'Counts items inside built dynamic array', 'Filters actors hitting >= 2 countries or apps'],
      ['strcat_array(set, ", ")', 'Formats array into readable CSV/text string', 'Clean display inside workbooks and exports']
    ],
    comparisonTitle: 'make_set vs. make_list vs. dcount in Triage Queries',
    comparisonHeaders: ['Function', 'Deduplicates Values', 'Primary DFIR Purpose'],
    comparisonRows: [
      ['make_set()', 'Yes (unique elements only)', 'Pivot summary of unique IPs, countries, or targets'],
      ['make_list()', 'No (retains order & repeats)', 'Timeline sequence of operations per session'],
      ['dcount()', 'Returns scalar count only', 'Fast accurate blast-radius ranking at scale']
    ],
    jsonTitle: 'Representative Collapsed Actor Profile Row',
    jsonSample: '{\n  "IPAddress": "198.51.100.73",\n  "TotalEvents": 148,\n  "UniqueUsers": 61,\n  "ResultCodes": ["50126", "53003", "0"],\n  "SampleApps": ["Office 365 Exchange Online", "Microsoft Graph"],\n  "SampleUsers": ["a.lee@contoso-demo.invalid", "m.chen@contoso-demo.invalid"]\n}',
    jsonWalkthrough: [
      'One compact JSON row captures 148 underlying log lines, highlighting immediately that ResultCodes contains both failure codes and a single "0" success.',
      'Checking UniqueUsers (61) alongside SampleUsers confirms scale without drowning the analyst table in dozens of repeated names.'
    ],
    commandTitle: 'KQL Query: One-Row-Per-IP Spray & Pivot Summary',
    commandSample: 'SigninLogs\n| where TimeGenerated >= ago(24h)\n| order by TimeGenerated asc\n| summarize TotalEvents = count(), UniqueUsers = dcount(UserPrincipalName), ResultCodes = make_set(ResultType, 10), Apps = make_set(AppDisplayName, 10), SampleUsers = make_set(UserPrincipalName, 20), OrderedStatus = make_list(ResultType, 15) by IPAddress\n| where UniqueUsers >= 10\n| order by UniqueUsers desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'IPAddress      TotalEvents UniqueUsers ResultCodes              SampleUsers\n-------------- ----------- ----------- ------------------------ --------------------------------\n198.51.100.73  148         61          ["50126","53003","0"]    ["a.lee@contoso-demo.invalid"]',
    triageSteps: [
      'Sort by timestamp before summarizing whenever make_list sequence matters.',
      'Pair make_set display limits (10-25) with dcount() so large sprays never hide real magnitude behind the 128-element default cap.',
      'Inspect array_length() filters to surface actors touching multiple apps, countries, or result codes.',
      'Export complete raw rows for winning actor IPs into AuditVane for full offline timeline inspection.'
    ],
    verificationChecklist: [
      'High-volume sets use explicit limits rather than silently clipping at 128.',
      'Approximate dcount matches exact targets when validating final incident counts for legal reporting.',
      'Dynamic array columns render cleanly via strcat_array where CSV exports are shared externally.'
    ],
    pitfalls: [
      'Remember make_set ignores empty strings in some types and treats differing case ("US" vs "us") as distinct values—wrap string columns with tolower() first.',
      'Very large make_list caps across wide lookbacks consume heavy worker memory and slow Sentinel queries noticeably.'
    ],
    faqs: [
      { q: 'What is the maximum array size for make_set?', a: 'Default is 128 entries; you can supply an explicit maxSize argument (up to 1,048,576), though pairing small caps with dcount() performs much better.' },
      { q: 'Does make_list guarantee chronological order?', a: 'Only if you sort explicitly with order by TimeGenerated asc immediately before summarize, and even then distributed partitions should be verified on ties.' },
      { q: 'Can make_set work on parsed JSON values?', a: 'Yes, cast extracted fields with tostring() before passing them into make_set() to avoid dynamic type mismatch errors.' }
    ],
    relatedSlugs: ['kql-multi-stage-bec-chain-detection', 'defender-alertinfo-alertevidence-kql', 'kql-join-types-officeactivity-signin']
  },
  {
    slug: 'kql-series-decompose-anomalies-m365',
    layoutVariant: 'hunting',
    seoTitle: 'series_decompose_anomalies M365 Log Spikes',
    title: 'Detecting M365 Volume Spikes Using KQL series_decompose_anomalies',
    description: 'Spot sudden phishing floods, MFA fatigue storms, and SharePoint download spikes using make-series and series_decompose_anomalies in KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'series_decompose_anomalies KQL',
    mitreId: 'T1530',
    relatedRules: ['AV-006', 'AV-010'],
    readTime: '8 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'Use KQL make-series paired with series_decompose_anomalies() to separate normal weekday-versus-weekend seasonality from genuine anomalies in EmailEvents, SigninLogs, or OfficeActivity volumes. Rather than firing fragile static thresholds, time-series decomposition computes an adaptive baseline and surfaces statistically significant spikes with positive anomaly scores.',
    intro: [
      'Static alerting rules like "more than 500 failed sign-ins per hour" constantly break across growing enterprises: they sleep through quiet weekend attacks and flood SOC queues during Monday morning password resets.',
      'KQL native time-series function series_decompose_anomalies automatically models trend and periodic seasonality, pinpointing true bursts in mail volume, failed MFA challenges, or SharePoint downloads with zero external ML pipelines.'
    ],
    deepDive: [
      'Feed make-series a uniform time step (such as step 1h) with default=0 so quiet overnight bins do not drop out and distort seasonality calculations. Aim for at least 14 days of history so weekly cycles establish accurately.',
      'Output returns three aligned arrays: anomalies (+1 for spike, -1 for drop, 0 for normal), score (positive magnitude for spikes, negative for drops), and baseline (expected volume). Expanding with mv-expand converts those arrays back into standard table rows.'
    ],
    scenario: [
      'Over a quiet Sunday at contoso-demo.invalid, inbound email volume hits 340 messages in one hour—normally below Monday peak thresholds of 800/hr. series_decompose_anomalies accounts for Sunday seasonality, assigns a strong positive spike score (+5.2), and surfaces a fresh phishing wave hours before Monday opening.'
    ],
    fieldTable: [
      ['make-series', 'Builds evenly spaced time-bucketed count array', 'Set default=0 to preserve quiet overnight bins'],
      ['series_decompose_anomalies()', 'Separates trend, seasonality, and spike residuals', 'Threshold parameter controls sensitivity (e.g., 2.5)'],
      ['anomalies (+1 / 0 / -1)', 'Categorical spike or drop indicator per bin', 'Filter == 1 for bursts, == -1 for logging outages'],
      ['score', 'Magnitude of deviation from expected baseline', 'Positive values rank the sharpest bursts first'],
      ['baseline', 'Predicted expected count for that specific hour', 'Gives transparent justification in SOC alerts']
    ],
    comparisonTitle: 'Static Thresholds vs. Time-Series Decomposition',
    comparisonHeaders: ['Factor', 'Static Threshold (> N/hr)', 'series_decompose_anomalies'],
    comparisonRows: [
      ['Weekend Quiet Attacks', 'Often missed below weekday ceiling', 'Detected accurately via weekly seasonality'],
      ['Logging Outages / Drops', 'Ignored silently', 'Caught cleanly by anomalies == -1 drop signal'],
      ['Tuning Maintenance', 'Frequent manual threshold edits', 'Adapts automatically as org grows']
    ],
    jsonTitle: 'Representative Decomposed Spike Output Row',
    jsonSample: '{\n  "TimeGenerated": "2026-12-07T06:00:00Z",\n  "ObservedCount": 340,\n  "Baseline": 48.2,\n  "AnomalyFlag": 1,\n  "Score": 5.24,\n  "Metric": "Inbound Phish Volume"\n}',
    jsonWalkthrough: [
      'ObservedCount of 340 looks modest compared to a weekday peak, yet Baseline was only 48.2 on Sunday morning—yielding Score 5.24.',
      'This exact same query inverted (AnomalyFlag == -1) detects silent telemetry connector outages instantly.'
    ],
    commandTitle: 'KQL Query: Hourly Inbound Email Spike & Logging-Drop Detection',
    commandSample: 'EmailEvents\n| where Timestamp >= ago(14d) and EmailDirection == "Inbound"\n| make-series MsgCount = count() default=0 on Timestamp from ago(14d) to now() step 1h\n| extend (Anomalies, Score, Baseline) = series_decompose_anomalies(MsgCount, 2.5, -1, "linefit")\n| mv-expand Timestamp to typeof(datetime), MsgCount to typeof(long), Anomalies to typeof(double), Score to typeof(double), Baseline to typeof(double)\n| where Anomalies == 1 and Timestamp >= ago(2d)\n| project Timestamp, MsgCount, Baseline = round(Baseline, 1), Score = round(Score, 2)\n| order by Score desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'Timestamp            MsgCount Baseline Score\n-------------------- -------- -------- -----\n2026-12-07T06:00:00Z 340      48.2     5.24',
    triageSteps: [
      'Choose a 14-day to 30-day lookback window with 1h step bins to model business-week seasonality reliably.',
      'Inspect spikes where Anomalies == 1 over the latest 24-48 hours and pivot into raw logs for that exact hour.',
      'Configure a companion rule checking Anomalies == -1 on OfficeActivity or SigninLogs to alert on ingestion breaks.',
      'Lower false alarms by tuning sensitivity (2.5 to 3.5) and adding minimum count floors like MsgCount >= 50.'
    ],
    verificationChecklist: [
      'make-series specifies explicit from/to bounds and default=0 so zero-volume hours stay intact.',
      'Typed mv-expand conversions prevent runtime type mismatches in Sentinel analytics rules.',
      'Minimum absolute count floor avoids alerting on trivial noise spikes (e.g., 1 vs. 5 events).'
    ],
    pitfalls: [
      'Running series_decompose_anomalies on fewer than 7 days of data breaks weekly seasonality modeling and creates false alarms on normal Mondays.',
      'Do not run individual per-user series across 50,000 employees on tiny 5-minute bins inside a single scheduled rule; aggregate tenant-wide or restrict to VIP/admin watchlists.'
    ],
    faqs: [
      { q: 'What sensitivity threshold should I start with?', a: '2.5 catches moderate spikes well in hunting; increase to 3.0-4.0 for automated alerting rules requiring lower noise.' },
      { q: 'Can this detect stopped Sentinel log connectors?', a: 'Yes—switch where Anomalies == 1 to where Anomalies == -1 to detect sudden unexpected ingestion drops immediately.' },
      { q: 'Does linefit differ from avg trend?', a: 'linefit models gradual upward/downward organizational growth better than flat avg, making it ideal for growing M365 tenants.' }
    ],
    relatedSlugs: ['kql-sharepoint-download-zscore-exfil', 'sentinel-anomalies-table-hunting-kql', 'kql-mailitemsaccessed-throttle-alert']
  },
  {
    slug: 'kql-geo-distance-impossible-travel-entra',
    layoutVariant: 'walkthrough',
    seoTitle: 'geo_distance_2points Impossible Travel KQL',
    title: 'Building Impossible Travel Detection with geo_distance_2points in KQL',
    description: 'Calculate true travel velocity between consecutive Entra ID sign-ins using geo_distance_2points and prev() in Sentinel SigninLogs KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'geo_distance_2points KQL',
    mitreId: 'T1078',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '8 min read',
    published: '2026-12-07',
    updated: '2026-12-09',
    directAnswer: 'Use KQL serialize, prev(), and geo_distance_2points() on Entra SigninLogs LocationDetails coordinates to compute real-world distance (km) and implied travel speed (km/h) between consecutive user logins. Filter out known corporate VPN egress hubs and require minimum distance (e.g., >500 km) alongside velocity (>900 km/h) to separate genuine session replay from IP geolocation jitter.',
    intro: [
      'Checking whether a user logged in from two different countries catches crude attacks, yet borders lie right next to each other across Europe and fail to catch cross-coast jumps inside the United States or Canada. Measuring actual spherical distance and travel speed eliminates that blind spot.',
      'KQL includes geo_distance_2points() natively, allowing SOC engineers to build transparent, auditable impossible-travel detections inside Sentinel without relying purely on black-box alerts.'
    ],
    deepDive: [
      'Notice argument order carefully: geo_distance_2points(lon1, lat1, lon2, lat2) expects LONGITUDE FIRST, then LATITUDE—the exact opposite of most human coordinate notation! Swapping them produces wildly wrong kilometer outputs or nulls.',
      'Always sort by UserPrincipalName asc, TimeGenerated asc and invoke serialize before calling prev(), checking PrevUser == UserPrincipalName so one employee row never compares against the previous employee.'
    ],
    scenario: [
      'An employee at contoso-demo.invalid signs in successfully from Austin (192.0.2.21) at 14:00 UTC and again from Amsterdam (198.51.100.88) 12 minutes later. geo_distance_2points returns ~8,120 km in 0.2 hours (>40,000 km/h), immediately confirming token replay or AiTM compromise.'
    ],
    fieldTable: [
      ['LocationDetails.geoCoordinates', 'Nested latitude and longitude object in SigninLogs', 'Extract longitude first, then latitude'],
      ['geo_distance_2points()', 'Returns great-circle distance in meters', 'Divide by 1000.0 for kilometers'],
      ['serialize + prev()', 'Compares current login row to prior login row', 'Verify PrevUser == UserPrincipalName strictly'],
      ['SpeedKmh', 'DistanceKm divided by TimeDiffHours', 'Thresholds >900 km/h and >500 km reduce noise'],
      ['IPAddress / UserAgent', 'Network and client agent deltas across jump', 'Different UserAgent reinforces theft conviction']
    ],
    comparisonTitle: 'Impossible Travel Triage: VPN Noise vs. True Replay',
    comparisonHeaders: ['Factor', 'Benign VPN / Cellular Routing', 'Probable Token Replay'],
    comparisonRows: [
      ['DeviceDetail.isCompliant', 'Both logins from managed compliant device', 'Second login from unmanaged browser/OS'],
      ['UserAgent / ClientApp', 'Identical Edge/Outlook desktop client', 'Sudden shift to curl, Linux, or unknown browser'],
      ['Network Provider', 'Known corporate SASE/VPN egress CIDR', 'Residential proxy, Tor, or hosting VPS IP']
    ],
    jsonTitle: 'Representative Impossible Travel Event Pair',
    jsonSample: '{\n  "UserPrincipalName": "sales.vp@contoso-demo.invalid",\n  "PrevTime": "2026-12-07T14:00:00Z",\n  "CurrTime": "2026-12-07T14:12:00Z",\n  "PrevIP": "192.0.2.21",\n  "CurrIP": "198.51.100.88",\n  "DistanceKm": 8120,\n  "SpeedKmh": 40600,\n  "DeviceChanged": true\n}',
    jsonWalkthrough: [
      'Even accounting for commercial aviation (~900 km/h), 40,600 km/h paired with DeviceChanged == true across distinct IPs eliminates plausible physical travel.',
      'Checking the same session inside AuditVane triggers AV-009 multi-country/IP correlation offline across exported Entra JSON.'
    ],
    commandTitle: 'KQL Query: Consecutive Entra Sign-In Impossible Travel Speed',
    commandSample: 'SigninLogs\n| where TimeGenerated >= ago(24h) and ResultType == "0"\n| extend Lat = todouble(LocationDetails.geoCoordinates.latitude), Lon = todouble(LocationDetails.geoCoordinates.longitude)\n| where isnotnull(Lat) and isnotnull(Lon)\n| order by UserPrincipalName asc, TimeGenerated asc\n| serialize\n| extend PrevUser = prev(UserPrincipalName), PrevTime = prev(TimeGenerated), PrevLat = prev(Lat), PrevLon = prev(Lon), PrevIP = prev(IPAddress), PrevLoc = prev(Location)\n| where UserPrincipalName == PrevUser and IPAddress != PrevIP\n| extend DistKm = round(geo_distance_2points(PrevLon, PrevLat, Lon, Lat) / 1000.0, 0)\n| extend Hours = max_of(datetime_diff("second", TimeGenerated, PrevTime) / 3600.0, 0.01)\n| extend SpeedKmh = round(DistKm / Hours, 0)\n| where DistKm >= 500 and SpeedKmh >= 900\n| project TimeGenerated, UserPrincipalName, PrevLoc, Location, PrevIP, IPAddress, DistKm, SpeedKmh',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'UserPrincipalName            PrevLoc Location PrevIP      IPAddress      DistKm SpeedKmh\n---------------------------- ------- -------- ----------- -------------- ------ --------\nsales.vp@contoso-demo.invalid US     NL       192.0.2.21  198.51.100.88  8120   40600',
    triageSteps: [
      'Verify longitude precedes latitude inside geo_distance_2points(PrevLon, PrevLat, Lon, Lat).',
      'Exclude approved corporate VPN and SASE egress CIDRs using ipv4_is_in_range or Watchlists.',
      'Check DeviceDetail.isCompliant and UserAgent transitions across PrevIP and IPAddress to cut mobile-carrier noise.',
      'Revoke refresh tokens and review downstream inbox rules or file downloads in AuditVane (AV-001/AV-009).'
    ],
    verificationChecklist: [
      'Coordinate parameter order (lon, lat) returns accurate km on known test city pairs.',
      'Known corporate VPN exit pools do not flood daily impossible-travel queues.',
      'Zero simultaneous sessions from unmanaged foreign hosts remain unrevoked.'
    ],
    pitfalls: [
      'Passing (lat, lon) instead of (lon, lat) silently corrupts distances and can throw null results whenever latitude exceeds 90 or longitude swaps.',
      'Mobile carriers and corporate cloud proxies (Zscaler, Netskope) routinely hop nearby country PoPs; requiring DistKm >= 500 plus device/agent checks avoids false-positive storms.'
    ],
    faqs: [
      { q: 'What units does geo_distance_2points return?', a: 'Meters—divide by 1000.0 to work cleanly in kilometers or 1609.34 for miles.' },
      { q: 'Can this query run on AADNonInteractiveUserSignInLogs?', a: 'Yes! Applying it to Non-Interactive refreshes catches post-phish cookie replay even when attackers never trigger an interactive login prompt.' },
      { q: 'What if LocationDetails coordinates are empty?', a: 'Skip rows where isnull(Lat) or isnull(Lon); occasionally private IPv6 relays or internal Microsoft calls lack geocoded coordinates.' }
    ],
    relatedSlugs: ['sentinel-aadnoninteractive-signin-kql', 'kql-ipv4-cidr-filtering-entra-signin', 'sentinel-aadriskyusers-userriskevents-kql']
  },
  {
    slug: 'kql-ipv4-cidr-filtering-entra-signin',
    layoutVariant: 'reference',
    seoTitle: 'ipv4_is_in_range CIDR Allowlist KQL',
    title: 'Reliable CIDR Allowlisting in Entra SigninLogs with ipv4_is_in_range KQL',
    description: 'Replace brittle string prefix checks with KQL ipv4_is_in_range and ipv4_is_in_any_range to filter corporate VPN CIDRs and RFC 5737 ranges safely.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'ipv4_is_in_any_range KQL',
    mitreId: 'T1078',
    relatedRules: ['AV-006', 'AV-009'],
    readTime: '6 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'Never exclude office or VPN subnets from Entra SigninLogs using startswith() string matching, which accidentally allows spoofed adjacent prefixes (such as 192.0.2.1 matching 192.0.2.100). Use KQL ipv4_is_in_range() or ipv4_is_in_any_range() with dynamic CIDR arrays—and guard IPv6 addresses cleanly so dual-stack logins never drop or error.',
    intro: [
      'Half of all noisy Entra detection rules suffer from weak IP exclusion logic. Writing where IPAddress !startswith "192.0.2.1" silently hides attackers sitting on 192.0.2.100 through 192.0.2.199 while failing completely on CIDR boundaries like /23 or /26.',
      'KQL provides native bitwise IPv4 CIDR functions that evaluate subnet membership accurately, cleanly, and fast enough to feed multi-subnet corporate Watchlists.'
    ],
    deepDive: [
      'ipv4_is_in_any_range(IPAddress, dynamic(["192.0.2.0/24", "198.51.100.0/24"])) checks membership across an entire list of office, VPN, and SASE subnets in one expression. Store those CIDRs in a Sentinel Watchlist rather than hardcoding them separately across 20 analytic rules.',
      'Crucial edge case: ipv4_is_in_any_range returns null for IPv6 strings! If you negate it naively via where not(ipv4_is_in_any_range(...)), SQL/KQL three-valued logic drops every IPv6 row silently—letting IPv6 attackers evade alerts! Wrap checks safely with isnull() or ipv6_is_in_any_range().'
    ],
    scenario: [
      'A detection engineer at contoso-demo.invalid replaces legacy startswith IP exclusions with ipv4_is_in_any_range wrapped in coalesce(..., false). Testing immediately reveals previously hidden IPv6 test traffic plus one adjacent subnet that naive prefix matching had been blinding.'
    ],
    fieldTable: [
      ['ipv4_is_in_range(ip, cidr)', 'Tests single IPv4 against one CIDR subnet', 'Exact bitwise mask matching without string bugs'],
      ['ipv4_is_in_any_range(ip, arr)', 'Tests IPv4 against dynamic array of CIDRs', 'Cleanly feeds Sentinel Watchlist subnet arrays'],
      ['ipv6_is_in_any_range(ip, arr)', 'IPv6 companion function for dual-stack tenants', 'Prevents blind spots on IPv6-only attackers'],
      ['iff(IPAddress has ":", ...)', 'Routes IPv6 separately from IPv4 checks', 'Stops null evaluations from dropping alerts'],
      ['toscalar(Watchlist)', 'Pulls live managed CIDR list at query runtime', 'Centralizes corporate egress maintenance once']
    ],
    comparisonTitle: 'String Matching vs. Proper CIDR Functions in KQL',
    comparisonHeaders: ['Expression', 'Risk / Limitation', 'Verdict'],
    comparisonRows: [
      ['!startswith "192.0.2.1"', 'Masks .10-.19, .100-.199 falsely', 'Avoid in security rules'],
      ['!ipv4_is_in_any_range(IP, CIDRs)', 'Returns null on IPv6, dropping rows silently', 'Unsafe without null guard'],
      ['coalesce(ipv4_is_in_any_range(...), false) == false', 'Exact IPv4 match; preserves IPv6 rows cleanly', 'Production best practice']
    ],
    jsonTitle: 'Representative Corporate Egress CIDR Watchlist Entry',
    jsonSample: '{\n  "Subnet": "192.0.2.0/24",\n  "Site": "HQ-Austin-Egress",\n  "NetworkType": "CorporateVPN",\n  "Owner": "NetOps",\n  "LastReviewed": "2026-12-08"\n}',
    jsonWalkthrough: [
      'Managing approved egress CIDRs in one structured Watchlist eliminates editing dozens of KQL rules whenever offices add backup ISP lines.',
      'Documenting Owner and LastReviewed makes stale forgotten cloud proxy exemptions easy to prune during audits.'
    ],
    commandTitle: 'KQL Query: IPv6-Safe Corporate CIDR Filtering on SigninLogs',
    commandSample: 'let CorpIPv4 = dynamic(["192.0.2.0/24", "198.51.100.0/24"]);\nlet CorpIPv6 = dynamic(["2001:db8::/32"]);\nSigninLogs\n| where TimeGenerated >= ago(7d) and ResultType == "0"\n| extend IsCorpV4 = coalesce(ipv4_is_in_any_range(IPAddress, CorpIPv4), false)\n| extend IsCorpV6 = coalesce(ipv6_is_in_any_range(IPAddress, CorpIPv6), false)\n| where not(IsCorpV4 or IsCorpV6)\n| summarize Logins = count(), Users = dcount(UserPrincipalName) by IPAddress, Location\n| order by Logins desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'IPAddress       Location Logins Users\n--------------- -------- ------ -----\n203.0.113.45    NL       14     2\n2001:db8:abcd::1 DE      3      1',
    triageSteps: [
      'Audit existing Sentinel and XDR rules for fragile startswith() or contains() IP allowlist checks.',
      'Move approved office and VPN CIDRs into one Sentinel Watchlist or XDR query constant.',
      'Wrap both ipv4_is_in_any_range and ipv6_is_in_any_range with coalesce(..., false) so IPv6 rows never disappear.',
      'Test every updated rule with synthetic RFC 5737 IPv4 and RFC 3849 IPv6 addresses before deploying.'
    ],
    verificationChecklist: [
      'Zero IP allowlists rely on string startswith() matching.',
      'IPv6 rows evaluate safely to false instead of null inside negation filters.',
      'Corporate CIDR inventory has assigned NetOps ownership and quarterly review cadence.'
    ],
    pitfalls: [
      'Remember that shared cloud-proxy ranges (for example, multi-tenant SASE pools) carry traffic from external companies too—pair CIDR allowlists with tenant-specific device compliance or egress assertions.',
      'An IPv4-mapped IPv6 string (::ffff:192.0.2.1) requires normalization if present in custom proxy logs.'
    ],
    faqs: [
      { q: 'Why does not(ipv4_is_in_any_range()) hide IPv6 logins?', a: 'When given an IPv6 string, ipv4_is_in_any_range returns null. In KQL, not(null) evaluates as null (falsy), causing the entire IPv6 row to be silently dropped.' },
      { q: 'Can I pass a Watchlist column into ipv4_is_in_any_range?', a: 'Yes—materialize the Watchlist into a dynamic array using toscalar(_GetWatchlist("CorpCIDRs") | summarize make_set(Subnet)).' },
      { q: 'Does ipv4_lookup work faster for huge threat-intel feeds?', a: 'Yes, for thousands of IOC CIDRs, evaluate ipv4_lookup rather than stuffing huge lists inside ipv4_is_in_any_range.' }
    ],
    relatedSlugs: ['sentinel-watchlists-vip-asn-triage', 'kql-geo-distance-impossible-travel-entra', 'kql-conditional-access-gap-hunting']
  },
  {
    slug: 'kql-multi-stage-bec-chain-detection',
    layoutVariant: 'walkthrough',
    seoTitle: 'Multi-Stage BEC Chain Detection in KQL',
    title: 'Multi-Stage Business Email Compromise Chain Detection in Sentinel KQL',
    description: 'Correlate risky Entra logins, mailbox searches, inbox rules, and forwarding into one high-conviction multi-stage BEC detection rule using KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'multi-stage BEC KQL',
    mitreId: 'T1114',
    relatedRules: ['AV-001', 'AV-007', 'AV-008'],
    readTime: '9 min read',
    published: '2026-12-08',
    updated: '2026-12-10',
    directAnswer: 'Standalone alerts for inbox rules or logins produce frequent noise, whereas chaining three sequential behaviors—anomalous Entra login (SigninLogs), financial keyword mailbox search (OfficeActivity), and stealth rule or forwarding creation—yields near-zero false positives. Use KQL union or multi-join stage scoring per user inside a 24-hour window to catch complete Business Email Compromise chains automatically.',
    intro: [
      'A classic Business Email Compromise unfolds as a predictable sequence: gain access via phishing or token replay, search the inbox for wire or invoice threads, hide incoming replies with a stealth rule, and divert future correspondence externally.',
      'Chaining those exact stages inside one Sentinel KQL analytic rule eliminates noisy single-event alerts and hands the SOC a pre-assembled attack timeline whenever a human mailbox crosses multiple kill-chain stages rapidly.'
    ],
    deepDive: [
      'Using a weighted stage model works far more reliably than brittle strict A-then-B-then-C joins (which break if an attacker reverses search and rule order or triggers across midnight). Assign each stage a distinct tag inside a union, then count distinct Stage tags per normalized UserId.',
      'Requiring StageCount >= 2 (or >= 3 for Critical paging) ensures even busy executives creating legitimate vacation rules never page an on-call analyst unless paired with risky authentication or keyword searches.'
    ],
    scenario: [
      'Inside 55 minutes at contoso-demo.invalid, ap.manager@contoso-demo.invalid experiences an anomalous login from 203.0.113.111 (Stage 1), runs a SearchQueryInitiatedExchange query for "wire OR invoice" (Stage 2), and creates a New-InboxRule moving replies to RSS Feeds (Stage 3). The KQL chain rule fires one Critical incident capturing all three events.'
    ],
    fieldTable: [
      ['Stage 1: Auth', 'Risky or foreign ResultType == 0 login in SigninLogs', 'Anchors initial unauthorized IP and UserAgent'],
      ['Stage 2: Recon', 'Financial SearchQueryInitiatedExchange in OfficeActivity', 'Keywords like wire, invoice, ACH confirm motive'],
      ['Stage 3: Persist', 'New-InboxRule, Set-InboxRule, or Set-Mailbox forwarding', 'Conceals replies or diverts mail externally'],
      ['NormUser', 'Lowercased UPN unifying Entra and Purview schemas', 'Prevents casing mismatches dropping chain hits'],
      ['StageCount', 'Distinct count of stages hit within rolling window', 'Score >= 3 triggers Critical high-conviction page']
    ],
    comparisonTitle: 'Single-Signal Alerting vs. Multi-Stage BEC Chaining',
    comparisonHeaders: ['Approach', 'Typical False-Positive Rate', 'Containment Speed'],
    comparisonRows: [
      ['InboxRule alerts alone', 'Moderate-High (legitimate mail rules)', 'Slower due to manual context gathering'],
      ['Risky Login alerts alone', 'Moderate (VPN/travel noise)', 'Unclear whether attacker entered Exchange'],
      ['3-Stage KQL Chain Rule', 'Very Low (near-zero noise)', 'Immediate high-conviction session kill']
    ],
    jsonTitle: 'Representative Multi-Stage BEC Correlation Summary',
    jsonSample: '{\n  "NormUser": "ap.manager@contoso-demo.invalid",\n  "StageCount": 3,\n  "StagesHit": ["1_RiskySignIn", "2_FinancialSearch", "3_InboxRule"],\n  "SourceIPs": ["203.0.113.111"],\n  "FirstSeen": "2026-12-08T14:02:00Z",\n  "LastSeen": "2026-12-08T14:57:00Z"\n}',
    jsonWalkthrough: [
      'Grouping all three stages into a single summary immediately answers who, from what IP, across what exact 55-minute dwell window—ready for containment.',
      'Reproducing this same multi-stage correlation offline requires only dropping Purview CSV and Entra JSON files into AuditVane (AV-001, AV-006, AV-007).'
    ],
    commandTitle: 'KQL Query: 3-Stage Weighted BEC Kill-Chain Detection',
    commandSample: 'let Lookback = ago(24h);\nlet S1_Auth = SigninLogs | where TimeGenerated >= Lookback and ResultType == "0" and RiskLevelDuringSignIn in ("medium", "high") | project TimeGenerated, NormUser = tolower(UserPrincipalName), IP = IPAddress, Stage = "1_RiskySignIn", Detail = AppDisplayName;\nlet S2_Search = OfficeActivity | where TimeGenerated >= Lookback and Operation == "SearchQueryInitiatedExchange" and Parameters has_any ("wire", "invoice", "ach", "bank", "iban") | project TimeGenerated, NormUser = tolower(UserId), IP = replace_regex(ClientIP, @":\\d+$", ""), Stage = "2_FinancialSearch", Detail = Operation;\nlet S3_Rule = OfficeActivity | where TimeGenerated >= Lookback and Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules", "Set-Mailbox") | project TimeGenerated, NormUser = tolower(UserId), IP = replace_regex(ClientIP, @":\\d+$", ""), Stage = "3_InboxRule", Detail = Operation;\nunion S1_Auth, S2_Search, S3_Rule\n| summarize StageCount = dcount(Stage), StagesHit = make_set(Stage, 5), IPs = make_set(IP, 10), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by NormUser\n| where StageCount >= 2\n| order by StageCount desc, LastSeen desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'NormUser                        StageCount StagesHit                                              IPs\n------------------------------- ---------- ------------------------------------------------------ -----------------\nap.manager@contoso-demo.invalid 3          ["1_RiskySignIn","2_FinancialSearch","3_InboxRule"]  ["203.0.113.111"]',
    triageSteps: [
      'Tune the Stage 1 filter to match your tenant RiskLevel or non-corporate CIDR rules.',
      'Investigate any StageCount >= 3 hit as Critical immediately: revoke sessions, reset password, and check finance payments.',
      'Inspect Stage 3 rule targets and delete malicious InboxRules or Set-Mailbox forwarding.',
      'Run full historical exports through AuditVane to uncover additional AV-004 MFA additions or AV-012 deletions.'
    ],
    verificationChecklist: [
      'Rule executes smoothly inside Sentinel schedule window with 24h rolling lookback.',
      'All IP ports stripped and UPNs lowercased prior to union grouping.',
      'Response playbook halts pending outgoing wire communications alongside Entra session revocation.'
    ],
    pitfalls: [
      'Financial employees legitimately search for "invoice" or "wire" daily; keep Stage 2 paired inside the multi-stage union rather than firing standalone search alerts.',
      'Remember that OAuth token replay often hits AADNonInteractiveUserSignInLogs rather than interactive SigninLogs—include both tables in Stage 1 for complete coverage.'
    ],
    faqs: [
      { q: 'Why use union instead of sequential joins?', a: 'A union + dcount(Stage) captures out-of-order steps, scales far faster across large workspaces, and works cleanly even when one stage occurs across a different IP.' },
      { q: 'What threshold triggers an automated page?', a: 'Score StageCount >= 2 as Medium triage queue and StageCount >= 3 as Critical high-confidence paging.' },
      { q: 'Does AuditVane run this exact multi-stage check offline?', a: 'Yes, dropping Entra JSON and Purview CSV exports into AuditVane surfaces AV-001, AV-006, AV-007, and AV-008 together locally.' }
    ],
    relatedSlugs: ['sentinel-officeactivity-cross-join-kql', 'kql-stealth-inboxrule-regex-detection', 'kql-mailitemsaccessed-throttle-alert']
  },
  {
    slug: 'kql-oauth-consent-burst-detection-rule',
    layoutVariant: 'hunting',
    seoTitle: 'OAuth Consent Burst Detection KQL Rule',
    title: 'Detecting Illicit OAuth Consent Grants and Bursts in Entra AuditLogs KQL',
    description: 'Build Sentinel AuditLogs KQL detections for illicit OAuth Consent to application events, broad Mail.Read grants, and multi-user consent bursts.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'OAuth consent detection KQL',
    mitreId: 'T1528',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'Illicit OAuth consent phishing grants third-party apps persistent mailbox or file access without stealing passwords or MFA tokens. Monitor Entra AuditLogs for "Consent to application" and "Add delegated permission grant" alongside TargetResources modifiedProperties containing high-risk scopes (Mail.Read, Files.ReadWrite, MailboxSettings.ReadWrite) or sudden multi-user consent bursts targeting one newly registered app.',
    intro: [
      'Traditional password resets and MFA upgrades do zero good if a user already clicked Accept on a malicious OAuth permission screen. Armed with a delegated refresh token, the rogue app queries Exchange and SharePoint independently over Microsoft Graph.',
      'Querying Entra AuditLogs inside Sentinel detects both high-privilege single consents and horizontal consent-phishing waves hitting multiple employees within minutes.'
    ],
    deepDive: [
      'Check OperationName values "Consent to application", "Add OAuth2PermissionGrant", and "Add app role assignment to service principal". Unpack TargetResources[].modifiedProperties using mv-expand to extract the exact Scope string granted—especially separating harmless openid/profile scopes from Mail.Read, Mail.Send, or Files.ReadWrite.All.',
      'Also watch whether ConsentAction.Reason contains "IsAdminConsent: true", signaling tenant-wide delegated access exposing every mailbox across the organization simultaneously.'
    ],
    scenario: [
      'Within 9 minutes at contoso-demo.invalid, three finance employees click Accept on an unverified app named "PDF-Signer-Cloud" requesting Mail.ReadWrite and Files.Read.All. AuditLogs surfaces the sudden consent burst immediately, enabling rapid enterprise app disablement and token revocation.'
    ],
    fieldTable: [
      ['OperationName', 'Consent to application or Add delegated permission grant', 'Captures both user and admin OAuth approvals'],
      ['InitiatedBy.user.userPrincipalName', 'User or admin approving the permission screen', 'Multi-user burst on one app confirms campaign'],
      ['TargetResources.displayName', 'Name of Enterprise App receiving access', 'Spot lookalike PDF/DocuSign/SharePoint lures'],
      ['ConsentContext.IsAdminConsent', 'Boolean marking tenant-wide admin approval', 'True impacts every mailbox across the tenant'],
      ['ModifiedProperties (Scope)', 'Space-delimited Graph permissions granted', 'Prioritize Mail, Files, Directory, RoleManagement']
    ],
    comparisonTitle: 'Benign SaaS Consent vs. Illicit Consent Phishing',
    comparisonHeaders: ['Indicator', 'Approved Enterprise App', 'Suspicious OAuth Grant'],
    comparisonRows: [
      ['Scopes Requested', 'Minimal openid, profile, User.Read', 'Mail.ReadWrite, Mail.Send, Files.ReadWrite.All'],
      ['Publisher Verification', 'Verified enterprise SaaS publisher', 'Unverified multi-tenant app, newly registered'],
      ['Grant Pattern', 'Planned admin-consented rollout', 'Unscheduled employee burst via email lure']
    ],
    jsonTitle: 'Representative OAuth Consent AuditLogs Payload',
    jsonSample: '{\n  "TimeGenerated": "2026-12-09T10:14:22Z",\n  "OperationName": "Consent to application",\n  "Result": "success",\n  "InitiatedBy": { "user": { "userPrincipalName": "fin.user@contoso-demo.invalid", "ipAddress": "192.0.2.63" } },\n  "TargetResources": [\n    { "displayName": "PDF-Signer-Cloud", "modifiedProperties": [{ "displayName": "ConsentAction.Permissions", "newValue": "Mail.ReadWrite Files.Read.All" }] }\n  ]\n}',
    jsonWalkthrough: [
      'Extracting ConsentAction.Permissions directly from modifiedProperties catches Mail.ReadWrite and Files.Read.All immediately without manual portal browsing.',
      'AuditVane rule AV-005 performs this exact extraction offline across exported Entra Directory Audit JSON files.'
    ],
    commandTitle: 'KQL Query: High-Risk OAuth Scopes & Consent Burst Detection',
    commandSample: 'AuditLogs\n| where TimeGenerated >= ago(7d) and Result == "success"\n| where OperationName in ("Consent to application", "Add delegated permission grant", "Add app role assignment to service principal")\n| mv-expand TR = TargetResources\n| mv-expand MP = TR.modifiedProperties\n| where tostring(MP.newValue) has_any ("Mail.", "Files.", "MailboxSettings", "Directory.ReadWrite", "RoleManagement")\n| extend AppName = tostring(TR.displayName), Actor = tostring(InitiatedBy.user.userPrincipalName), Scopes = tostring(MP.newValue)\n| summarize ConsentCount = count(), Actors = make_set(Actor, 15), Scopes = make_set(Scopes, 10) by AppName, OperationName\n| order by ConsentCount desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'AppName           OperationName           ConsentCount Actors\n----------------- ----------------------- ------------ ----------------------------------\nPDF-Signer-Cloud  Consent to application  3            ["fin.user@contoso-demo.invalid"]',
    triageSteps: [
      'Run the AuditLogs consent rule daily and prioritize any unverified app requesting Mail, Files, or Directory scopes.',
      'Check Entra Enterprise Applications to verify publisher domain and whether Admin Consent was granted.',
      'Revoke malicious oauth2PermissionGrants, delete the Enterprise Application, and revoke user refresh tokens.',
      'Export Entra Audit JSON and Non-Interactive sign-ins into AuditVane to surface AV-005 and AV-003 follow-on abuse.'
    ],
    verificationChecklist: [
      'User consent settings restrict unverified apps or enforce admin consent workflow.',
      'Revoked Enterprise App shows zero subsequent Graph calls in AADNonInteractiveUserSignInLogs.',
      'Affected employees completed awareness outreach regarding the lure message.'
    ],
    pitfalls: [
      'Popular approved productivity integrations (CRM plugins, meeting schedulers) trigger legitimate Mail.Read grants; build an explicit AppId allowlist rather than suppressing by DisplayName.',
      'Remember that modifiedProperties sometimes nests quoted escaped JSON strings inside newValue, so use has_any matching cleanly.'
    ],
    faqs: [
      { q: 'Does resetting a user password revoke an OAuth app grant?', a: 'No! Password resets and MFA changes do not delete delegated OAuth grants—you must explicitly remove the grant or Enterprise Application.' },
      { q: 'Should tenants disable user OAuth consent?', a: 'Yes, restricting user consent to verified publishers requesting low-impact permissions (or requiring admin approval) blocks most illicit consent phishing.' },
      { q: 'Where do app-only consents appear?', a: 'Look for OperationName "Add app role assignment to service principal" in AuditLogs alongside the same TargetResources scope expansion.' }
    ],
    relatedSlugs: ['kql-service-principal-secret-added-kql', 'sentinel-aadserviceprincipal-signin-kql', 'kql-conditional-access-gap-hunting']
  },
  {
    slug: 'kql-sharepoint-download-zscore-exfil',
    layoutVariant: 'reference',
    seoTitle: 'SharePoint Download Z-Score Exfil KQL',
    title: 'Detecting SharePoint Mass Downloads via Z-Score Baselines in KQL',
    description: 'Catch departing-employee and intruder SharePoint/OneDrive data exfiltration using rolling Z-scores in Sentinel OfficeActivity KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'SharePoint download Z-score KQL',
    mitreId: 'T1530',
    relatedRules: ['AV-010'],
    readTime: '7 min read',
    published: '2026-12-09',
    updated: '2026-12-11',
    directAnswer: 'Fixed thresholds like "over 100 SharePoint downloads" spam alerts on designers while missing stealthy theft by light users who normally download two files weekly. Compute each user rolling 30-day mean and standard deviation (stdev) on OfficeActivity FileDownloaded counts, then flag Z-scores >= 3.0 paired with a minimum file floor (e.g., >= 30 files) for high-precision exfiltration hunting.',
    intro: [
      'A graphic designer routinely syncs 300 assets daily while an executive assistant averages 4 documents. Any single static download threshold fails one of those roles completely—causing either constant alert fatigue or silent intellectual-property theft.',
      'Per-user Z-score baselining inside Sentinel KQL adapts directly to each employee historical habit, surfacing abrupt departures from personal norms immediately.'
    ],
    deepDive: [
      'Remember to include FileSyncDownloadedFull alongside FileDownloaded, because attackers and departing employees frequently sync entire document libraries via OneDrive desktop rather than clicking Download in a browser.',
      'Guard against divide-by-zero when a user has flat variance (stdev == 0) using max_of(StdDev, 1.0), and require TodayCount >= 30 so jumping from 1 file to 5 files never triggers an exfiltration page.'
    ],
    scenario: [
      'A departing engineer at contoso-demo.invalid averages 6 files/day (StdDev 3.1) over 30 days. Two days before resignation, OfficeActivity logs 84 FileDownloaded and FileSyncDownloadedFull events—returning a Z-score of 25.1 despite staying under a naive 100-file rule.'
    ],
    fieldTable: [
      ['Operation (FileDownloaded / FileSyncDownloadedFull)', 'Browser/API download vs. OneDrive sync pull', 'Combine both to prevent sync evasion'],
      ['AvgDaily / StdDaily', '30-day baseline mean and standard deviation per user', 'Adapts uniquely to heavy vs. light roles'],
      ['ZScore', '(TodayCount - AvgDaily) / max_of(StdDaily, 1.0)', '>= 3.0 flags sharp personal spike'],
      ['SourceFileName / Site_Url', 'Downloaded filenames and target library', 'Highlights HR, Legal, or M&A exposure'],
      ['ClientIP / UserAgent', 'Network and HTTP client issuing downloads', 'Non-corporate IP elevates exfil conviction']
    ],
    comparisonTitle: 'Fixed Download Threshold vs. Per-User Z-Score',
    comparisonHeaders: ['Employee Role', 'Static Threshold (>100/day)', 'Z-Score (>= 3.0 & >= 30 files)'],
    comparisonRows: [
      ['Marketing Designer (avg 250/d)', 'Daily false-positive flood', 'Normal (Z ~ 0.2) — suppressed cleanly'],
      ['Finance/Legal User (avg 6/d)', 'Misses 84-file theft completely', 'Caught cleanly (Z = 25.1)'],
      ['New Hire (no baseline)', 'Treated identically', 'Filter days observed >= 5 or fallback cap']
    ],
    jsonTitle: 'Representative Z-Score Exfiltration Hit',
    jsonSample: '{\n  "UserId": "eng.exit@contoso-demo.invalid",\n  "TodayCount": 84,\n  "BaselineAvg": 6.1,\n  "BaselineStd": 3.1,\n  "ZScore": 25.1,\n  "TopSites": ["https://contoso-demo.sharepoint.com/sites/IP-Specs"],\n  "ClientIP": "192.0.2.104"\n}',
    jsonWalkthrough: [
      'A Z-score of 25.1 exposes an extreme behavioral shift even though 84 files fell below typical static thresholds.',
      'Exporting the user CSV into AuditVane triggers AV-010 automatically and outputs every touched filename for legal/HR review.'
    ],
    commandTitle: 'KQL Query: Per-User SharePoint & OneDrive Download Z-Score',
    commandSample: 'let Hist = OfficeActivity\n| where TimeGenerated between (ago(31d) .. ago(1d))\n| where Operation in ("FileDownloaded", "FileSyncDownloadedFull")\n| summarize Daily = count() by UserId, bin(TimeGenerated, 1d)\n| summarize DaysSeen = count(), AvgDaily = avg(Daily), StdDaily = stdev(Daily) by UserId;\nOfficeActivity\n| where TimeGenerated >= ago(1d)\n| where Operation in ("FileDownloaded", "FileSyncDownloadedFull")\n| summarize TodayCount = count(), SampleFiles = make_set(SourceFileName, 10), Sites = make_set(Site_Url, 5), IPs = make_set(replace_regex(ClientIP, @":\\d+$", ""), 5) by UserId\n| join kind=leftouter Hist on UserId\n| extend SafeStd = max_of(coalesce(StdDaily, 1.0), 1.0), SafeAvg = coalesce(AvgDaily, 0.0)\n| extend ZScore = round((TodayCount - SafeAvg) / SafeStd, 1)\n| where TodayCount >= 30 and ZScore >= 3.0\n| order by ZScore desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'UserId                         TodayCount SafeAvg ZScore\n------------------------------ ---------- ------- ------\neng.exit@contoso-demo.invalid  84         6.1     25.1',
    triageSteps: [
      'Run the Z-score baseline query daily and prioritize hits touching Legal, Finance, R&D, or HR SharePoint sites.',
      'Verify whether ClientIP matches managed corporate egress or personal external networks.',
      'Correlate flagged users with AnonymousLinkCreated or SharingSet events in the same window.',
      'Export raw OfficeActivity records into AuditVane (AV-010) to generate a clean CSV filename manifest for HR/legal.'
    ],
    verificationChecklist: [
      'Both FileDownloaded and FileSyncDownloadedFull operations are covered in baseline and live windows.',
      'Guard rails prevent divide-by-zero nulls on low-variance users.',
      'Confirmed departing-employee incidents preserve full filename evidence before mailbox purge.'
    ],
    pitfalls: [
      'New employees or freshly provisioned contractor accounts lack 30-day history (coalesce SafeAvg to 0), so watch DaysSeen to distinguish onboarding bulk syncs from exits.',
      'Large ZIP downloads in SharePoint sometimes emit fewer FileDownloaded events than expected if users bundle folders; inspect OperationProperties or AuditData size hints when available.'
    ],
    faqs: [
      { q: 'Why combine TodayCount >= 30 with ZScore >= 3.0?', a: 'A pure Z-score without an absolute floor fires falsely when an ultra-light user jumps from 1 download per day to 6 downloads during a single normal meeting.' },
      { q: 'Does OneDrive desktop client appear in OfficeActivity?', a: 'Yes, initial full-file pulls register under FileSyncDownloadedFull inside SharePoint/OneDrive workload records.' },
      { q: 'Can AuditVane flag these downloads offline?', a: 'Yes—AuditVane rule AV-010 highlights SharePoint download bursts and sharing links locally without uploading sensitive filenames.' }
    ],
    relatedSlugs: ['kql-series-decompose-anomalies-m365', 'sentinel-officeactivity-cross-join-kql', 'kql-mailitemsaccessed-throttle-alert']
  },
  {
    slug: 'kql-mailitemsaccessed-throttle-alert',
    layoutVariant: 'playbook',
    seoTitle: 'MailItemsAccessed Throttle Alert KQL',
    title: 'Hunting Mailbox Exposure with MailItemsAccessed and IsThrottled in KQL',
    description: 'Audit MailItemsAccessed Sync vs Bind events and IsThrottled flags in Sentinel OfficeActivity to assess breach disclosure scope accurately.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'MailItemsAccessed IsThrottled KQL',
    mitreId: 'T1114',
    relatedRules: ['AV-007'],
    readTime: '7 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'Microsoft Purview logs MailItemsAccessed whenever an authorized user, sync client, or attacker accesses mailbox items—recording MailAccessType (Bind for single reads, Sync for bulk folder pulls) and IsThrottled inside OperationProperties. Detecting IsThrottled == "True" immediately flags high-volume access where Microsoft throttled audit logging, signaling potential bulk mail exposure requiring legal breach scoping.',
    intro: [
      'When legal counsel asks "did the attacker actually read customer PII inside that compromised executive mailbox?", MailItemsAccessed is the definitive Exchange Online evidence source. Without inspecting it, teams are forced to assume worst-case exposure across the entire mailbox history.',
      'Crucially, Microsoft throttles MailItemsAccessed logging when a single mailbox exceeds high read rates (roughly 1,000+ items per 24h window)—setting IsThrottled to True so defenders never misinterpret silence as safety.'
    ],
    deepDive: [
      'Distinguish MailAccessType == "Bind" (targeted individual message opens via OWA or Graph API) from "Sync" (bulk folder downloads typical of desktop Outlook caches or IMAP harvesting). Pair MailAccessType with AppAccessContext.ClientAppId and ClientIP to isolate attacker sessions cleanly from legitimate Outlook desktop syncs.',
      'Note that MailItemsAccessed requires Microsoft 365 E5 or Purview Audit (Premium) licensing to emit full item-level telemetry consistently.'
    ],
    scenario: [
      'After an AiTM session hijack at contoso-demo.invalid, legal requests confirmation of mailbox exposure. Querying OfficeActivity MailItemsAccessed uncovers 14 Bind events plus 1 IsThrottled == "True" Sync event from 198.51.100.175 using an unexpected Graph client—confirming broad mail exposure requiring formal notification scoping.'
    ],
    fieldTable: [
      ['Operation == MailItemsAccessed', 'Definitive mailbox read/sync audit telemetry', 'Requires E5 / Purview Audit Premium licensing'],
      ['MailAccessType (Bind / Sync)', 'Single message read vs. bulk folder pull', 'Sync from unfamiliar IP signals bulk harvesting'],
      ['IsThrottled', 'Indicates audit logging hit mailbox rate cap', 'True means complete message-ID list is truncated'],
      ['ClientIPAddress / UserAgent', 'Client network and app issuing reads', 'Separates attacker tool from user Outlook cache'],
      ['AppAccessContext.ClientAppId', 'OAuth application GUID reading mailbox', 'Exposes unauthorized Graph or third-party clients']
    ],
    comparisonTitle: 'Interpreting MailItemsAccessed Access Types',
    comparisonHeaders: ['Signal', 'Benign Outlook Behavior', 'Compromise / Breach Indicator'],
    comparisonRows: [
      ['MailAccessType == Bind', 'User opening emails from corporate IP', 'Unfamiliar IP/Graph app opening targeted messages'],
      ['MailAccessType == Sync', 'Trusted corporate Outlook desktop profile', 'New VPS IP pulling Inbox/Sent Items folders'],
      ['IsThrottled == True', 'Rare mass migration or corrupted OST rebuild', 'Coincides with risky login -> assume bulk exposure']
    ],
    jsonTitle: 'Representative Throttled MailItemsAccessed Event',
    jsonSample: '{\n  "TimeGenerated": "2026-12-10T06:48:11Z",\n  "Operation": "MailItemsAccessed",\n  "UserId": "exec@contoso-demo.invalid",\n  "ClientIP": "198.51.100.175",\n  "OperationProperties": [\n    { "Name": "MailAccessType", "Value": "Sync" },\n    { "Name": "IsThrottled", "Value": "True" }\n  ]\n}',
    jsonWalkthrough: [
      'When IsThrottled evaluates True alongside MailAccessType Sync from an unfamiliar external IP, Exchange stopped logging individual InternetMessageId entries for the remainder of that throttling window.',
      'AuditVane rule AV-007 automatically inspects OperationProperties for both MailAccessType and IsThrottled flags locally.'
    ],
    commandTitle: 'KQL Query: Detecting MailItemsAccessed Throttling & External Binds',
    commandSample: 'OfficeActivity\n| where TimeGenerated >= ago(14d) and Operation == "MailItemsAccessed"\n| extend Props = parse_json(OperationProperties)\n| mv-apply p = Props on (\n    summarize Bag = make_bag(pack(tostring(p.Name), tostring(p.Value)))\n)\n| extend AccessType = tostring(Bag.MailAccessType), Throttled = tostring(Bag.IsThrottled)\n| summarize Events = count(), ThrottledHits = countif(Throttled == "True"), AccessTypes = make_set(AccessType, 5) by UserId, replace_regex(ClientIP, @":\\d+$", "")\n| where ThrottledHits > 0 or Events >= 50\n| order by ThrottledHits desc, Events desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'UserId                      ClientIP        Events ThrottledHits AccessTypes\n--------------------------- --------------- ------ ------------- -----------\nexec@contoso-demo.invalid   198.51.100.175  15     1             ["Bind","Sync"]',
    triageSteps: [
      'Confirm mailbox holds Purview Audit Premium / E5 licensing before relying on absence of MailItemsAccessed.',
      'Execute the KQL OperationProperties query across the full compromise window to detect IsThrottled flags.',
      'Treat any IsThrottled == "True" event from an attacker IP as presumptive full-mailbox read exposure for legal review.',
      'Correlate matched ClientIP values in SigninLogs and AuditVane to prove exact session start/end timestamps.'
    ],
    verificationChecklist: [
      'High-value executive mailboxes emit MailItemsAccessed actively in baseline tests.',
      'No unexplained Sync or IsThrottled events originate from foreign or unmanaged IPs.',
      'Legal scoping package explicitly notes whether any throttling gap occurred.'
    ],
    pitfalls: [
      'Mistaking zero logged MailItemsAccessed rows in an unlicensed E3 tenant for "zero emails read"—verify MailItemsAccessed is enabled on target mailboxes first.',
      'Legitimate Outlook OST profile rebuilds can momentarily trigger IsThrottled == True; always corroborate ClientIP and UserAgent against Entra SigninLogs.'
    ],
    faqs: [
      { q: 'What does IsThrottled == True mean legally?', a: 'Because Exchange suppressed granular item logging for the throttled interval, responders generally cannot prove specific messages stayed unread and must scope risk conservatively.' },
      { q: 'Can MailItemsAccessed catch OAuth app reads?', a: 'Yes, delegated and application-permission reads over Microsoft Graph populate MailItemsAccessed carrying ClientAppId context.' },
      { q: 'Does AuditVane parse IsThrottled from Purview CSVs?', a: 'Yes, rule AV-007 unpacks OperationProperties.IsThrottled and MailAccessType automatically inside your browser.' }
    ],
    relatedSlugs: ['kql-multi-stage-bec-chain-detection', 'sentinel-parse-json-auditdata-kql-guide', 'kql-sharepoint-download-zscore-exfil']
  },
  {
    slug: 'kql-stealth-inboxrule-regex-detection',
    layoutVariant: 'hunting',
    seoTitle: 'Stealth InboxRule Regex Detection KQL',
    title: 'Detecting Stealth and Obfuscated Inbox Rules with KQL Regex Patterns',
    description: 'Catch punctuation-named, hidden-folder, and external-forwarding Exchange inbox rules using KQL regex on OfficeActivity and CloudAppEvents.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'stealth InboxRule KQL regex',
    mitreId: 'T1564',
    relatedRules: ['AV-001', 'AV-008'],
    readTime: '6 min read',
    published: '2026-12-10',
    updated: '2026-12-12',
    directAnswer: 'Business Email Compromise operators conceal mailbox persistence by naming Exchange inbox rules with punctuation or spaces ("..", "-", " "), hiding messages in RSS Feeds or Conversation History, setting MarkAsRead=True, or matching broad invoice keywords. Applying KQL matches regex alongside parsed Parameters catches stealth rules immediately across OfficeActivity and CloudAppEvents.',
    intro: [
      'When victims glance at Outlook Settings, a single-dot or blank-space inbox rule blends directly into the UI scrollbar. Meanwhile, matching incoming threads from key vendors silently relocate to RSS Feeds marked read so nobody spots the wire diversion.',
      'Combining KQL regex against rule names with semantic checks on target folders and actions eliminates deceptive naming tricks completely.'
    ],
    deepDive: [
      'Monitor all three mutation operations together: New-InboxRule, Set-InboxRule, and UpdateInboxRules. PowerShell and Graph scripts commonly log New-InboxRule or Set-InboxRule with Parameters arrays, whereas Outlook on the Web (OWA) often logs UpdateInboxRules storing RuleActions as escaped JSON inside OperationProperties.',
      'Match non-alphanumeric names (regex @"^[\\W_\\s]{1,5}$") alongside stealth destinations (RSS Feeds, Conversation History, Deleted Items, Junk, Archive) and forwarding flags (ForwardTo, ForwardAsAttachmentTo, RedirectTo).'
    ],
    scenario: [
      'An attacker sets a rule named ".." inside controller@contoso-demo.invalid moving all emails mentioning "ACH" or "bank" to Conversation History with MarkAsRead=True. The KQL regex rule catches the punctuation-only name and hidden destination within 5 minutes of creation.'
    ],
    fieldTable: [
      ['Operation', 'New-InboxRule, Set-InboxRule, UpdateInboxRules', 'Include all three to cover OWA & API clients'],
      ['Params.Name (regex)', 'Display name given to the inbox rule', 'Punctuation/space-only names hide in UI lists'],
      ['Params.MoveToFolder', 'Destination folder for matching emails', 'RSS Feeds, Conversation History, Deleted Items'],
      ['Params.MarkAsRead / DeleteMessage', 'Suppression flags silencing victim awareness', 'High-risk when combined with payment keywords'],
      ['Params.ForwardTo / RedirectTo', 'External SMTP copy or redirect target', 'Direct unauthorized exfiltration path (AV-008)']
    ],
    comparisonTitle: 'Typical User Rules vs. Stealth BEC Rules',
    comparisonHeaders: ['Rule Property', 'Legitimate Productivity Rule', 'Stealth BEC Rule'],
    comparisonRows: [
      ['Rule Name', 'Descriptive ("Team Newsletters", "JIRA")', 'Dots, dashes, single char, or blank space'],
      ['Destination Folder', 'Visible custom project folder', 'RSS Feeds, Conversation History, Deleted Items'],
      ['Actions Paired', 'Simple MoveToFolder only', 'Move + MarkAsRead + StopProcessingRules + Forward']
    ],
    jsonTitle: 'Representative Stealth Rule Extracted Dictionary',
    jsonSample: '{\n  "TimeGenerated": "2026-12-10T17:12:33Z",\n  "Operation": "New-InboxRule",\n  "UserId": "controller@contoso-demo.invalid",\n  "ClientIP": "203.0.113.12",\n  "RuleName": "..",\n  "MoveToFolder": "Conversation History",\n  "MarkAsRead": "True",\n  "StopProcessingRules": "True"\n}',
    jsonWalkthrough: [
      'Pairing punctuation RuleName ("..") with Conversation History and StopProcessingRules makes this rule invisible to casual mailbox review.',
      'AuditVane rule AV-001 scans all three inbox-rule operations locally with identical stealth-name and folder heuristics.'
    ],
    commandTitle: 'KQL Query: Stealth Rule Name, Folder & Forwarding Regex Hunt',
    commandSample: 'OfficeActivity\n| where TimeGenerated >= ago(14d)\n| where Operation in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules")\n| extend ParamArr = parse_json(Parameters)\n| mv-apply p = ParamArr on (\n    summarize Bag = make_bag(pack(tostring(p.Name), tostring(p.Value)))\n)\n| extend RuleName = tostring(Bag.Name), Dest = tostring(Bag.MoveToFolder), Fwd = strcat(tostring(Bag.ForwardTo), tostring(Bag.RedirectTo))\n| where RuleName matches regex @"^[\\W_\\s]{1,5}$"\n    or Dest has_any ("RSS", "Conversation History", "Deleted Items", "Junk")\n    or isnotempty(Fwd)\n| project TimeGenerated, UserId, ClientIP, Operation, RuleName, Dest, Fwd, MarkAsRead = tostring(Bag.MarkAsRead)',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'UserId                          Operation     RuleName Dest                 MarkAsRead\n------------------------------- ------------- -------- -------------------- ----------\ncontroller@contoso-demo.invalid New-InboxRule ..       Conversation History True',
    triageSteps: [
      'Run the regex hunt across 14 days covering New-InboxRule, Set-InboxRule, and UpdateInboxRules.',
      'Inspect flagged mailboxes via Get-InboxRule -IncludeHidden to uncover hidden rules not visible in standard OWA views.',
      'Remove confirmed malicious rules, recover diverted vendor threads from RSS/Conversation History, and revoke sessions.',
      'Load Purview UAL exports into AuditVane to surface accompanying AV-001, AV-007, and AV-008 hits.'
    ],
    verificationChecklist: [
      'Query covers both Parameters arrays (PowerShell) and OperationProperties (OWA UpdateInboxRules).',
      'Malicious hidden rules verified removed via Exchange PowerShell -IncludeHidden.',
      'Impacted external vendors notified if payment instructions were altered.'
    ],
    pitfalls: [
      'Note that Exchange supports completely hidden client-side rules manipulated outside standard PowerShell cmdlets; always run Get-InboxRule -IncludeHidden during full BEC IR.',
      'Legitimate IT spam rules sometimes move mail to Junk; require secondary stealth signals or unfamiliar ClientIPs to keep tuning clean.'
    ],
    faqs: [
      { q: 'Why do attackers put emails in RSS Feeds or Conversation History?', a: 'Most Outlook users never expand RSS Feeds or Conversation History, letting replies disappear silently without tripping Deleted Items suspicion.' },
      { q: 'What does StopProcessingRules do for attackers?', a: 'It prevents subsequent legitimate inbox rules from firing on diverted messages, protecting attacker concealment.' },
      { q: 'Can regex catch blank-space rule names?', a: 'Yes—the character class \\s inside ^[\\W_\\s]{1,5}$ matches single or multiple spaces, dots, hyphens, and punctuation names cleanly.' }
    ],
    relatedSlugs: ['sentinel-parse-json-auditdata-kql-guide', 'kql-multi-stage-bec-chain-detection', 'defender-emailevents-phishing-bec-kql']
  },
  {
    slug: 'kql-conditional-access-gap-hunting',
    layoutVariant: 'reference',
    seoTitle: 'Conditional Access Coverage Gap KQL',
    title: 'Hunting Conditional Access Coverage Gaps in Entra SigninLogs with KQL',
    description: 'Audit Entra SigninLogs and Report-Only policies in Sentinel KQL to uncover excluded apps, bypassed MFA, and notApplied Conditional Access gaps.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'Conditional Access gap KQL',
    mitreId: 'T1078',
    relatedRules: ['AV-002', 'AV-006'],
    readTime: '7 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'Even mature Microsoft 365 tenants leave accidental holes in Entra Conditional Access via broad group exclusions, newly added SaaS apps, or lingering Report-Only rules. Filter SigninLogs for ResultType == "0" where ConditionalAccessStatus == "notApplied" or AuthenticationRequirement == "singleFactorAuthentication", grouping by AppDisplayName and ClientAppUsed to close coverage gaps before attackers abuse them.',
    intro: [
      'A single forgotten group exclusion or newly integrated cloud app missing MFA turns strong Conditional Access posture into Swiss cheese. Attackers actively probe excluded resource IDs and single-factor endpoints during credential-stuffing campaigns.',
      'Running a weekly SigninLogs coverage-gap query reveals every real successful login that slipped past Conditional Access enforcement completely.'
    ],
    deepDive: [
      'Distinguish ConditionalAccessStatus == "notApplied" (zero enforcing policies matched the login) from "success" (at least one policy matched and passed). Note that a login passing only an innocuous block-legacy policy still logs success even if MFA was never challenged—so always pair with AuthenticationRequirement == "singleFactorAuthentication".',
      'Expand ConditionalAccessPolicies with mv-expand separately to spot Report-Only policies returning reportOnlyFailure, showing the exact readiness impact before toggling enforcement On.'
    ],
    scenario: [
      'A weekly audit at contoso-demo.invalid finds 11 successful logins with ConditionalAccessStatus == "notApplied" hitting a legacy HR web portal connected via SSO. Closing the exclusion gap adds MFA and compliant-device protection immediately without breaking employee workflows.'
    ],
    fieldTable: [
      ['ConditionalAccessStatus', 'Summary CA outcome (success, failure, notApplied)', 'notApplied + ResultType 0 exposes blind spots'],
      ['AuthenticationRequirement', 'singleFactorAuthentication vs. multiFactorAuthentication', 'Single-factor success marks missing MFA coverage'],
      ['AppDisplayName / ClientAppUsed', 'Target application and client protocol', 'Highlights newly onboarded or legacy apps'],
      ['DeviceDetail.isCompliant', 'Intune/Entra compliance boolean', 'Flags unmanaged BYOD endpoints slipping in'],
      ['ConditionalAccessPolicies', 'Per-policy JSON verdict array', 'Checks reportOnlyFailure readiness before enforcement']
    ],
    comparisonTitle: 'Conditional Access Outcomes Ranked by Exposure',
    comparisonHeaders: ['ResultCombination', 'Security Meaning', 'Remediation Action'],
    comparisonRows: [
      ['CA=notApplied + singleFactor', 'Zero CA rules enforced, password-only access', 'Immediate policy scoping required'],
      ['CA=success + singleFactor', 'Policy matched but did not require MFA', 'Upgrade grant controls to require MFA'],
      ['CA=reportOnlyFailure', 'Policy would block/challenge if enforced', 'Validate exceptions, then switch On']
    ],
    jsonTitle: 'Representative Single-Factor Coverage Gap Log',
    jsonSample: '{\n  "TimeGenerated": "2026-12-11T12:08:00Z",\n  "UserPrincipalName": "hr.staff@contoso-demo.invalid",\n  "AppDisplayName": "Legacy-HR-Portal",\n  "ClientAppUsed": "Browser",\n  "ResultType": "0",\n  "ConditionalAccessStatus": "notApplied",\n  "AuthenticationRequirement": "singleFactorAuthentication"\n}',
    jsonWalkthrough: [
      'Both ConditionalAccessStatus (notApplied) and AuthenticationRequirement (singleFactorAuthentication) confirm Legacy-HR-Portal accepted a bare password login.',
      'Checking AppDisplayName aggregates let admins prioritize fixing the highest-traffic uncovered applications first.'
    ],
    commandTitle: 'KQL Query: Successful Single-Factor & Unprotected App Sign-Ins',
    commandSample: 'SigninLogs\n| where TimeGenerated >= ago(7d) and ResultType == "0"\n| where ConditionalAccessStatus == "notApplied" or AuthenticationRequirement == "singleFactorAuthentication"\n| summarize Logins = count(), Users = dcount(UserPrincipalName), Clients = make_set(ClientAppUsed, 5), CAStates = make_set(ConditionalAccessStatus, 5) by AppDisplayName\n| order by Users desc, Logins desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'AppDisplayName    Logins Users Clients      CAStates\n----------------- ------ ----- ------------ ---------------\nLegacy-HR-Portal  11     4     ["Browser"]  ["notApplied"]',
    triageSteps: [
      'Run the weekly gap summary across 7 days focusing on ResultType == "0" successes.',
      'Verify legitimate break-glass accounts separately so intentional emergency exclusions do not obscure real app gaps.',
      'Review Conditional Access target app scope ("All cloud apps" preferred over manual inclusion lists).',
      'Check AuditVane offline Entra JSON exports for AV-002 legacy apps and AV-006 unprotected sign-ins.'
    ],
    verificationChecklist: [
      'Every production app in the top-users list enforces MFA or documented compensating control.',
      'Report-Only policies carry scheduled cutover review dates rather than idling indefinitely.',
      'Break-glass accounts remain excluded only from risky lockout policies and monitored with Critical alerts.'
    ],
    pitfalls: [
      'Entra portal health tokens and certain Windows broker flows log internal singleFactor tokens even under MFA enforcement via session persistence; verify Interactive browser logins separately.',
      'Always exclude trusted emergency break-glass accounts carefully when migrating Report-Only policies to Enabled so admins cannot lock themselves out.'
    ],
    faqs: [
      { q: 'Why does singleFactorAuthentication appear if MFA is enabled?', a: 'Either the login satisfied a trusted location/exclusion bypassing MFA, or a persistent device claim/session satisfied prior MFA silently without fresh challenge.' },
      { q: 'Is All Cloud Apps better than picking apps one by one?', a: 'Yes—scoping baseline MFA policies to All Cloud Apps prevents newly onboarded SaaS tools from launching unprotected.' },
      { q: 'Should I check AADNonInteractiveUserSignInLogs too?', a: 'Yes, inspect non-interactive refreshes when validating token-binding and session lifetime policies.' }
    ],
    relatedSlugs: ['sentinel-signinlogs-mv-expand-kql-guide', 'kql-legacy-auth-bypass-hunting-rule', 'kql-mfa-method-downgrade-detection-kql']
  },
  {
    slug: 'kql-legacy-auth-bypass-hunting-rule',
    layoutVariant: 'playbook',
    seoTitle: 'Legacy Auth Bypass Hunting KQL Rule',
    title: 'Hunting Legacy Authentication Bypasses in Entra SigninLogs with KQL',
    description: 'Detect IMAP4, POP3, Authenticated SMTP, and Exchange ActiveSync legacy auth sprays and successful bypasses in Entra SigninLogs using KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'legacy auth bypass KQL',
    mitreId: 'T1110',
    relatedRules: ['AV-002', 'AV-003', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-11',
    updated: '2026-12-13',
    directAnswer: 'Legacy authentication clients—IMAP4, POP3, Authenticated SMTP, MAPI/RPC, and older Exchange ActiveSync—cannot execute interactive MFA prompts, enabling credential stuffing and quiet mail theft. Filter SigninLogs and AADNonInteractiveUserSignInLogs on ClientAppUsed excluding Browser and Mobile Apps and Desktop clients to catch both failed spray waves and any ResultType == "0" policy bypasses.',
    intro: [
      'Even after organizations deploy MFA tenant-wide, a single forgotten Conditional Access exclusion or legacy service-account exception for IMAP4 or SMTP opens an unauthenticated backdoor straight into Exchange Online.',
      'Querying ClientAppUsed directly exposes both failed password-spray noise hitting valid employee mailboxes and rare catastrophic successes slipping past MFA.'
    ],
    deepDive: [
      'Monitor both failed and successful legacy attempts: bursts of 50126 (wrong password) or 53003 (blocked by Conditional Access) prove threat actors are actively spraying your tenant, while any ResultType == "0" demands immediate containment.',
      'Also watch Authenticated SMTP specifically: compromised accounts frequently abuse SMTP auth from script clients to blast phishing messages without generating OWA browser telemetry.'
    ],
    scenario: [
      'A forgotten contractor exclusion at contoso-demo.invalid permits IMAP4 login from 192.0.2.188 with ResultType == "0" alongside 34 failed spray hits against peers. The KQL legacy-auth rule isolates the exact bypass immediately, letting SOC revoke tokens and remove the legacy exception within 10 minutes.'
    ],
    fieldTable: [
      ['ClientAppUsed', 'Protocol tag (IMAP4, POP3, Authenticated SMTP)', 'Any non-modern client signals legacy auth path'],
      ['ResultType', '0 = bypassed/allowed; 53003 = CA blocked; 50126 = bad pwd', 'ResultType 0 is Critical; bursts indicate spraying'],
      ['IPAddress / Location', 'Origin network attempting legacy auth', 'Foreign hosting IPs confirm automated tools'],
      ['UserAgent', 'SMTP/IMAP library string or legacy mail client', 'Scripted signatures mirror AuditVane AV-003'],
      ['ConditionalAccessStatus', 'Confirms whether CA caught or skipped the protocol', 'notApplied reveals policy gap immediately']
    ],
    comparisonTitle: 'Modern Auth vs. Legacy Auth in Entra Telemetry',
    comparisonHeaders: ['ClientAppUsed', 'Supports MFA', 'Recommended Policy'],
    comparisonRows: [
      ['Browser / Mobile Apps and Desktop clients', 'Yes (OAuth 2.0 / FIDO2)', 'Require MFA + compliant device'],
      ['IMAP4 / POP3 / Exchange ActiveSync', 'No interactive MFA support', 'Block globally via Conditional Access'],
      ['Authenticated SMTP', 'No interactive MFA support', 'Disable org-wide; migrate apps to OAuth/API']
    ],
    jsonTitle: 'Representative Legacy Auth Bypass Log',
    jsonSample: '{\n  "TimeGenerated": "2026-12-11T05:22:14Z",\n  "UserPrincipalName": "contractor@contoso-demo.invalid",\n  "ClientAppUsed": "IMAP4",\n  "AppDisplayName": "Office 365 Exchange Online",\n  "IPAddress": "192.0.2.188",\n  "ResultType": "0",\n  "ConditionalAccessStatus": "notApplied"\n}',
    jsonWalkthrough: [
      'ClientAppUsed == "IMAP4" returning ResultType "0" with ConditionalAccessStatus notApplied proves a live single-factor bypass bypassing MFA completely.',
      'AuditVane rule AV-002 flags every legacy ClientAppUsed record automatically whether ResultType succeeded or failed.'
    ],
    commandTitle: 'KQL Query: Legacy Auth Sprays & Successful MFA Bypasses',
    commandSample: 'SigninLogs\n| where TimeGenerated >= ago(7d)\n| where ClientAppUsed !in ("Browser", "Mobile Apps and Desktop clients", "")\n| summarize Total = count(), Successes = countif(ResultType == "0"), CABlocked = countif(ResultType == "53003"), BadPwd = countif(ResultType == "50126"), IPs = make_set(IPAddress, 10) by ClientAppUsed, UserPrincipalName\n| order by Successes desc, Total desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'ClientAppUsed UserPrincipalName               Total Successes CABlocked BadPwd\n------------- ------------------------------- ----- --------- --------- ------\nIMAP4         contractor@contoso-demo.invalid 4     1         0         3',
    triageSteps: [
      'Run the legacy-auth query across 7 days and sort immediately by Successes descending.',
      'For any Successes > 0, check ConditionalAccessPolicies to uncover which exclusion allowed legacy access.',
      'Disable Basic Auth on the mailbox and in Exchange Authentication Policies, then reset password and revoke tokens.',
      'Load Entra Sign-In JSON exports into AuditVane to surface complete AV-002 legacy hits and AV-003 agent patterns.'
    ],
    verificationChecklist: [
      'Zero unauthorized accounts succeed over IMAP4, POP3, SMTP, or legacy ActiveSync.',
      'Conditional Access Block Legacy Authentication policy covers All Users without stale exceptions.',
      'Remaining SMTP relay services are documented and migrating to OAuth 2.0 or relay connectors.'
    ],
    pitfalls: [
      'Copiers, scanners, and legacy ticketing apps often break if Authenticated SMTP is flipped off blindly—audit historical ClientAppUsed counts for 30 days first.',
      'Some older automated health scripts omit ClientAppUsed (blank string); check UserAgent alongside empty ClientAppUsed before excluding.'
    ],
    faqs: [
      { q: 'Are failed 53003 legacy hits still worth tracking?', a: 'Yes! Spikes of 53003 confirm attackers hold valid passwords or are spraying employee usernames—forcing password resets if 53003 fires on a valid password.' },
      { q: 'Does Security Defaults block legacy auth automatically?', a: 'Yes, Microsoft Entra Security Defaults blocks legacy authentication protocols, though P1/P2 tenants using custom Conditional Access must enforce it explicitly.' },
      { q: 'Does AuditVane catch IMAP4/POP3 offline?', a: 'Yes—rule AV-002 highlights all legacy auth ClientAppUsed entries across imported Entra Interactive and Non-Interactive JSON files.' }
    ],
    relatedSlugs: ['defender-identitylogonevents-hunting-kql', 'kql-conditional-access-gap-hunting', 'kql-mfa-method-downgrade-detection-kql']
  },
  {
    slug: 'kql-mfa-method-downgrade-detection-kql',
    layoutVariant: 'hunting',
    seoTitle: 'MFA Method Downgrade Detection KQL',
    title: 'Detecting MFA Method Additions and Downgrades in Entra AuditLogs KQL',
    description: 'Catch unauthorized Authenticator additions, SMS downgrades, and Temporary Access Pass issuance in Entra AuditLogs with KQL detection rules.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'MFA downgrade detection KQL',
    mitreId: 'T1098',
    relatedRules: ['AV-004', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'Immediately after compromising a session, attackers register a backup MFA device or downgrade strong FIDO2 protection to SMS/voice via My Sign-Ins to maintain long-term access. Monitor Entra AuditLogs for "User registered security info", "Admin registered security info", and "User deleted security info", inspecting ResultReason and ModifiedProperties for new Authenticator, phone, or Temporary Access Pass factors.',
    intro: [
      'A password reset fails to evict an intruder who quietly registered a rogue Authenticator app or SMS number during a two-minute session hijack. Security-info mutations rank among the highest-signal persistence indicators inside Microsoft 365.',
      'Querying Entra AuditLogs detects both stealth self-service registrations and suspicious helpdesk-issued downgrades or Temporary Access Passes before attackers lock out legitimate owners.'
    ],
    deepDive: [
      'Separate self-service mutations (Actor == TargetUser) from admin-assisted mutations (Actor != TargetUser). Helpdesk resets deleting FIDO2 or registering SMS deserve strict scrutiny against approved voice-verification tickets, especially on VIP or privileged admin targets.',
      'Pair MFA mutation AuditLogs with SigninLogs for the same InitiatedBy IPAddress within +/- 30 minutes: any security-info edit made from an unfamiliar hosting IP or foreign country confirms active account takeover.'
    ],
    scenario: [
      'Four minutes after a suspicious login at contoso-demo.invalid, AuditLogs records "User registered security info" adding a new hardware/app token from 198.51.100.166 followed by deletion of the victim phone factor. KQL links both events to the attacker IP, triggering instant purge and FIDO2 re-onboarding.'
    ],
    fieldTable: [
      ['OperationName', 'User registered/deleted security info, Admin variants', 'Captures all MFA method lifecycle edits'],
      ['ResultReason', 'Describes exact factor added (SMS, Authenticator, TAP)', 'Flags weaker factor additions or TAP creation'],
      ['InitiatedBy.user.ipAddress', 'Source IP submitting the MFA modification', 'Foreign/VPS IP strongly indicates takeover'],
      ['TargetResources.userPrincipalName', 'Account whose MFA factors changed', 'Prioritize executives and Tier-0 admin targets'],
      ['ModifiedProperties', 'Old vs. new StrongAuthenticationMethod values', 'Confirms exact downgrade from FIDO2 to SMS']
    ],
    comparisonTitle: 'Routine Device Upgrade vs. Rogue MFA Persistence',
    comparisonHeaders: ['Context', 'Normal Phone Upgrade', 'Post-Compromise Persistence'],
    comparisonRows: [
      ['Source IP / Device', 'Known corporate office or compliant laptop', 'Unfamiliar hosting IP immediately post-phish'],
      ['Change Sequence', 'Adds Authenticator; keeps or migrates safely', 'Adds rogue app/SMS and deletes original factor'],
      ['Timing', 'Business hours matching IT ticket', 'Off-hours immediately after risky SigninLogs hit']
    ],
    jsonTitle: 'Representative MFA Security-Info AuditLogs Entry',
    jsonSample: '{\n  "TimeGenerated": "2026-12-12T03:04:19Z",\n  "OperationName": "User registered security info",\n  "Result": "success",\n  "ResultReason": "User registered Authenticator App with Notification",\n  "InitiatedBy": { "user": { "userPrincipalName": "cfo@contoso-demo.invalid", "ipAddress": "198.51.100.166" } },\n  "TargetResources": [{ "userPrincipalName": "cfo@contoso-demo.invalid" }]\n}',
    jsonWalkthrough: [
      'A successful self-service Authenticator registration on an executive account at 03:04 UTC from an unfamiliar external IP is a textbook post-AiTM persistence marker.',
      'AuditVane rule AV-004 automatically surfaces every Entra MFA registration and deletion across imported Directory Audit JSON files.'
    ],
    commandTitle: 'KQL Query: Security-Info Additions, Deletions & Strong-Factor Downgrades',
    commandSample: 'AuditLogs\n| where TimeGenerated >= ago(7d)\n| where OperationName has_any ("security info", "User registered", "Admin registered", "StrongAuthenticationMethod", "Temporary Access Pass")\n| extend Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress), Target = tostring(TargetResources[0].userPrincipalName)\n| project TimeGenerated, OperationName, Result, Actor, ActorIP, Target, ResultReason\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'TimeGenerated        OperationName                 Actor                       ActorIP         ResultReason\n-------------------- ----------------------------- --------------------------- --------------- ----------------------------------\n2026-12-12T03:04:19Z User registered security info cfo@contoso-demo.invalid    198.51.100.166  User registered Authenticator App',
    triageSteps: [
      'Run the security-info AuditLogs rule continuously and route VIP/admin hits straight to high-priority triage.',
      'Check SigninLogs around ActorIP to confirm whether a risky or non-compliant session preceded the registration.',
      'Remove unauthorized MFA methods, issue a fresh Temporary Access Pass verified out-of-band, and revoke all sessions.',
      'Drop Entra Directory Audit JSON into AuditVane to surface AV-004 alerts alongside AV-009 multi-country hops.'
    ],
    verificationChecklist: [
      'Unauthorized Authenticator, SMS, or phone factors are deleted from Entra authentication methods.',
      'Conditional Access requires phishing-resistant MFA or compliant device to open My Sign-Ins security-info portal.',
      'Helpdesk verification procedures block social-engineered MFA resets without strong callback verification.'
    ],
    pitfalls: [
      'New-hire onboarding weeks generate high volumes of legitimate "User registered security info" rows; cross-join with Account Creation timestamps or exclude first-day onboarding networks.',
      'Notice the subtle label difference between Entra Admin resets ("Admin registered security info") and self-service changes—match with has_any ("security info") so neither is missed.'
    ],
    faqs: [
      { q: 'Why protect mysignins.microsoft.com with stricter Conditional Access?', a: 'Protecting security-info registration with compliant-device or phishing-resistant MFA stops stolen browser cookies from registering attacker MFA devices.' },
      { q: 'What is a Temporary Access Pass (TAP) risk?', a: 'A compromised helpdesk admin can mint a time-limited TAP to satisfy MFA and register their own device silently—always alert on TAP creation.' },
      { q: 'Does AuditVane detect MFA changes offline?', a: 'Yes, rule AV-004 highlights security-info additions, deletions, and method changes inside exported Entra Audit JSON and Purview UAL CSV files.' }
    ],
    relatedSlugs: ['kql-pim-off-hours-activation-hunting', 'kql-conditional-access-gap-hunting', 'sentinel-signinlogs-mv-expand-kql-guide']
  },
  {
    slug: 'kql-pim-off-hours-activation-hunting',
    layoutVariant: 'playbook',
    seoTitle: 'PIM Off-Hours Activation Hunting KQL',
    title: 'Hunting Off-Hours PIM Role Activations and Setting Edits in KQL',
    description: 'Detect suspicious Privileged Identity Management activations, weekend Global Admin escalations, and weakened PIM policies in Entra AuditLogs KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'PIM activation hunting KQL',
    mitreId: 'T1098',
    relatedRules: ['AV-011', 'AV-004'],
    readTime: '7 min read',
    published: '2026-12-12',
    updated: '2026-12-14',
    directAnswer: 'Entra Privileged Identity Management (PIM) logs every just-in-time role activation and policy edit inside AuditLogs under Category == "RoleManagement". Filter for off-hours or weekend activations (hourofday / dayofweek), Tier-0 roles like Global or Exchange Administrator, and "Update role setting in PIM" modifications to spot compromised eligible admins or stealth privilege escalation.',
    intro: [
      'Moving standing Global Administrators to just-in-time PIM eligibility dramatically shrinks blast radius—yet it does not stop an intruder holding a hijacked admin cookie from activating the role at 03:00 Sunday morning.',
      'Monitoring PIM activations and policy edits in Sentinel catches both abnormal elevation timing and quieter tampering where an attacker disables approval gates or extends activation durations.'
    ],
    deepDive: [
      'Watch two separate operation families in AuditLogs: activation events ("Add member to role completed (PIM activation)") and structural policy edits ("Update role setting in PIM", "Add eligible member to role"). Policy edits weakening MFA or removing justification requirements precede larger privilege abuses.',
      'Always evaluate both UTC hourofday() adjusted to your organization primary time zone and dayofweek() (Saturday = 6d, Sunday = 0d) to flag out-of-window escalations cleanly.'
    ],
    scenario: [
      'At 02:31 UTC on Sunday, an eligible admin at contoso-demo.invalid activates Global Administrator with a one-word justification ("fix") from 203.0.113.177. AuditLogs flags both the weekend timestamp and unapproved IP, enabling SOC intervention before tenant-wide Conditional Access policies are altered.'
    ],
    fieldTable: [
      ['OperationName', 'PIM activation completed or Update role setting in PIM', 'Separates temporary use from persistent weakening'],
      ['InitiatedBy.user.userPrincipalName', 'Admin requesting or modifying role access', 'Cross-check against scheduled on-call rotation'],
      ['InitiatedBy.user.ipAddress', 'Source network performing the elevation', 'Non-corporate IP signals hijacked admin session'],
      ['TargetResources[0].displayName', 'Directory role name (Global, Exchange, App Admin)', 'Prioritize Tier-0 control-plane roles'],
      ['ResultReason', 'User-supplied business justification text', 'Blank or single-word reasons on VIP roles stand out']
    ],
    comparisonTitle: 'Authorized On-Call PIM vs. Suspicious Activation',
    comparisonHeaders: ['Factor', 'Legitimate Maintenance', 'High-Risk Activation'],
    comparisonRows: [
      ['Schedule & Ticket', 'Scheduled window with ITSM change number', 'Weekend/off-hours with vague justification'],
      ['Source Egress', 'Approved PAW or corporate VPN subnet', 'Unfamiliar external IP or hosting provider'],
      ['Follow-On Action', 'Scoped read or documented fix', 'Disables CA, adds secrets, or edits PIM rules']
    ],
    jsonTitle: 'Representative Off-Hours PIM Activation AuditLogs Event',
    jsonSample: '{\n  "TimeGenerated": "2026-12-12T02:31:08Z",\n  "Category": "RoleManagement",\n  "OperationName": "Add member to role completed (PIM activation)",\n  "Result": "success",\n  "ResultReason": "fix",\n  "InitiatedBy": { "user": { "userPrincipalName": "it.admin@contoso-demo.invalid", "ipAddress": "203.0.113.177" } },\n  "TargetResources": [{ "displayName": "Global Administrator" }]\n}',
    jsonWalkthrough: [
      'Even though PIM technically functioned as configured, combining Sunday 02:31 UTC, external IP 203.0.113.177, and vague justification "fix" creates an immediate high-severity alert.',
      'AuditVane rule AV-011 flags PIM activations, eligible grants, and role-setting edits locally across exported Directory Audit JSON files.'
    ],
    commandTitle: 'KQL Query: Off-Hours PIM Activations & Role-Setting Changes',
    commandSample: 'AuditLogs\n| where TimeGenerated >= ago(14d) and Category == "RoleManagement"\n| where OperationName has_any ("PIM", "Add member to role", "Update role setting")\n| extend LocalTime = TimeGenerated - 6h\n| extend Hour = hourofday(LocalTime), Dow = dayofweek(LocalTime)\n| extend IsOffHours = (Hour < 7 or Hour >= 19 or Dow == 0d or Dow == 6d)\n| extend RoleName = tostring(TargetResources[0].displayName), Actor = tostring(InitiatedBy.user.userPrincipalName), ActorIP = tostring(InitiatedBy.user.ipAddress)\n| where IsOffHours or OperationName has "Update role setting"\n| project TimeGenerated, LocalTime, OperationName, RoleName, Actor, ActorIP, ResultReason\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'OperationName                                 RoleName             Actor                           ActorIP         ResultReason\n--------------------------------------------- -------------------- ------------------------------- --------------- ------------\nAdd member to role completed (PIM activation) Global Administrator it.admin@contoso-demo.invalid   203.0.113.177   fix',
    triageSteps: [
      'Adjust the LocalTime offset (-6h in example) to match your organization primary operating timezone.',
      'Verify every off-hours Tier-0 activation against on-call maintenance calendars and approved ITSM tickets.',
      'Inspect subsequent AuditLogs operations by the same Actor inside 2 hours for CA edits or secret additions.',
      'Audit exported Directory Audit JSON inside AuditVane (AV-011) if suspected account compromise occurred.'
    ],
    verificationChecklist: [
      'Tier-0 PIM policies enforce phishing-resistant MFA on activation plus documented approval gates.',
      'Every Update role setting in PIM event triggers immediate Security Operations review.',
      'No permanent standing Global Administrators remain outside break-glass accounts.'
    ],
    pitfalls: [
      'Global teams spanning APAC, EMEA, and Americas generate normal activations around the clock—use per-user Watchlist time zones rather than a single global UTC cutoff.',
      'Notice that self-activation emits separate request and completion AuditLogs rows; filter for "completed" or deduplicate by CorrelationId when counting activations.'
    ],
    faqs: [
      { q: 'Does PIM stop session-cookie hijackers from elevating?', a: 'Only if Conditional Access authentication contexts require fresh phishing-resistant MFA and compliant devices during activation.' },
      { q: 'Why alert on Update role setting in PIM even during business hours?', a: 'Weakening approval requirements, removing MFA checks, or lengthening activation windows dramatically widens long-term blast radius.' },
      { q: 'Does AuditVane flag PIM edits offline?', a: 'Yes, rule AV-011 flags Add member to role, Add eligible member to role, and Update role setting in PIM.' }
    ],
    relatedSlugs: ['kql-mfa-method-downgrade-detection-kql', 'defender-identitydirectoryevents-kql', 'sentinel-watchlists-vip-asn-triage']
  },
  {
    slug: 'kql-service-principal-secret-added-kql',
    layoutVariant: 'hunting',
    seoTitle: 'Service Principal Secret Creation KQL',
    title: 'Detecting Rogue Service Principal Secrets and Certs in AuditLogs KQL',
    description: 'Alert on unauthorized client secret or certificate additions to Entra Enterprise Apps using AuditLogs KQL and correlate first secret usage.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'service principal secret KQL',
    mitreId: 'T1098',
    relatedRules: ['AV-005', 'AV-011'],
    readTime: '7 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'When attackers compromise an Application Admin or Global Admin account, appending a secondary client secret or certificate to an existing high-privilege Entra service principal establishes silent, MFA-free persistence. Monitor AuditLogs for "Update application - Certificates and secrets management" and "Add service principal credentials", correlating immediately with AADServicePrincipalSignInLogs for first-time token use.',
    intro: [
      'Creating a brand-new rogue Enterprise Application often trips governance alerts. Adding one quiet backup client secret to an already-approved backup or reporting app—one that already holds broad Microsoft Graph rights—blends effortlessly into routine configuration logs.',
      'Monitoring credential-addition events inside Entra AuditLogs and tying them to live secret authentication exposes this classic cloud backdoor rapidly.'
    ],
    deepDive: [
      'Expand TargetResources[].modifiedProperties searching for KeyDescription or KeyIdentifier. Check whether the app already holds high-value Graph permissions (Mail.Read, RoleManagement, Directory.ReadWrite.All) to prioritize alerts sharply.',
      'Note that both App Registration changes ("Update application - Certificates and secrets management") and Enterprise App service principal edits ("Add service principal credentials") represent distinct persistence paths—include both in your KQL filter.'
    ],
    scenario: [
      'An attacker briefly accesses an app-admin session at contoso-demo.invalid and appends a 2-year secret named "sync-backup" onto an existing HR connector app. AuditLogs catches the credential addition inside 10 minutes, and joining AADServicePrincipalSignInLogs catches its first login from 198.51.100.144.'
    ],
    fieldTable: [
      ['OperationName', 'Update application - Certificates and secrets management', 'Primary signal for added app secrets or certs'],
      ['Add service principal credentials', 'Direct credential attach to Enterprise App SP object', 'Equally dangerous alternate persistence path'],
      ['InitiatedBy.user.userPrincipalName', 'Admin account or CI/CD SP creating the secret', 'Unexpected human actor on automation apps'],
      ['TargetResources.displayName', 'App receiving the new credential', 'Cross-check privilege tier of target AppId'],
      ['ModifiedProperties.newValue', 'Contains KeyDescription and expiry metadata', 'Long multi-year expiry flags abnormal secret']
    ],
    comparisonTitle: 'Planned Rotation vs. Backdoor Secret Injection',
    comparisonHeaders: ['Signal', 'Authorized CI/CD Rotation', 'Rogue Backdoor Credential'],
    comparisonRows: [
      ['Actor Identity', 'Approved DevOps pipeline or documented owner', 'Compromised admin or unexpected IP address'],
      ['Credential Format', 'Short-lived cert or Workload Identity Fed.', 'Long-lived client secret with vague label'],
      ['First Usage Source', 'Known Azure/vendor egress IP', 'External VPS or unknown country IP']
    ],
    jsonTitle: 'Representative Secret Addition AuditLogs Payload',
    jsonSample: '{\n  "TimeGenerated": "2026-12-13T18:05:11Z",\n  "OperationName": "Update application - Certificates and secrets management",\n  "Result": "success",\n  "InitiatedBy": { "user": { "userPrincipalName": "app.admin@contoso-demo.invalid", "ipAddress": "198.51.100.144" } },\n  "TargetResources": [\n    { "displayName": "HR-Graph-Sync", "modifiedProperties": [{ "displayName": "KeyDescription", "newValue": "[KeyDisplayName=sync-backup]" }] }\n  ]\n}',
    jsonWalkthrough: [
      'Appending a new secret onto HR-Graph-Sync inherits every permission that app already holds across Microsoft Graph without triggering a new OAuth consent prompt.',
      'AuditVane flags these credential-injection operations automatically under rule AV-005 inside Entra Directory Audit JSON.'
    ],
    commandTitle: 'KQL Query: Application Secret & Certificate Additions',
    commandSample: 'AuditLogs\n| where TimeGenerated >= ago(14d) and Result == "success"\n| where OperationName has_any ("Certificates and secrets", "Add service principal credentials", "Update service principal")\n| mv-expand TR = TargetResources\n| extend AppName = tostring(TR.displayName), AppObjId = tostring(TR.id), Actor = coalesce(tostring(InitiatedBy.user.userPrincipalName), tostring(InitiatedBy.app.displayName)), ActorIP = tostring(InitiatedBy.user.ipAddress)\n| mv-expand MP = TR.modifiedProperties\n| where tostring(MP.displayName) has "Key"\n| project TimeGenerated, OperationName, AppName, AppObjId, Actor, ActorIP, PropName = tostring(MP.displayName), NewVal = tostring(MP.newValue)\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'OperationName                                           AppName       Actor                            ActorIP\n------------------------------------------------------- ------------- -------------------------------- ---------------\nUpdate application - Certificates and secrets management HR-Graph-Sync app.admin@contoso-demo.invalid   198.51.100.144',
    triageSteps: [
      'Verify every secret or certificate addition against app-owner change tickets immediately.',
      'Check AADServicePrincipalSignInLogs for the new KeyId authenticating from unfamiliar IPs.',
      'Revoke unauthorized secrets, review granted Graph app roles, and rotate legitimate overlapping credentials.',
      'Inspect actor sign-in telemetry in AuditVane (AV-005/AV-011) to confirm how admin access was obtained.'
    ],
    verificationChecklist: [
      'Unauthorized client secrets are removed and verified rejected in sign-in logs.',
      'High-privilege applications transition toward short-lived certs or Workload Identity Federation.',
      'Scheduled rule alerts on both App Registration and Service Principal credential additions.'
    ],
    pitfalls: [
      'Note that automated secret-rotation tools running as Service Principals leave InitiatedBy.user empty—using coalesce() with InitiatedBy.app.displayName prevents blank actor fields.',
      'Do not suppress updates silently on apps labeled "Test" or "Dev" unless you verify they hold zero production Graph permissions.'
    ],
    faqs: [
      { q: 'Why do attackers inject secrets on existing apps instead of registering new ones?', a: 'Existing apps already carry approved permissions and rarely trigger new-app consent alerts or admin review queues.' },
      { q: 'Can this event occur without any human user?', a: 'Yes, an attacker controlling a privileged automation service principal can create secrets on other apps via Graph API, logged under InitiatedBy.app.' },
      { q: 'How do I revoke just the rogue secret without breaking production?', a: 'Match ServicePrincipalCredentialKeyId in AADServicePrincipalSignInLogs to delete only the unauthorized key entry inside App Registrations.' }
    ],
    relatedSlugs: ['sentinel-aadserviceprincipal-signin-kql', 'kql-oauth-consent-burst-detection-rule', 'sentinel-aadmanagedidentity-signin-kql']
  },
  {
    slug: 'kql-defender-alert-suppression-abuse',
    layoutVariant: 'reference',
    seoTitle: 'Defender Alert Suppression Abuse KQL',
    title: 'Detecting Defender Alert Suppression, Tuning, and Rule Tampering KQL',
    description: 'Monitor CloudAppEvents and AzureActivity for disabled Sentinel analytics rules, Defender alert suppression edits, and security control tampering.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'Defender alert suppression KQL',
    mitreId: 'T1562',
    relatedRules: ['AV-011', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-13',
    updated: '2026-12-15',
    directAnswer: 'Attackers with elevated security permissions disable detections, add broad alert suppression rules, or pause Sentinel analytics rules to stay invisible during data exfiltration. Query AzureActivity for deleted or disabled Sentinel alert rules and CloudAppEvents/OfficeActivity for modified Defender suppression rules, mailbox audit disabling, or Purview policy removals to catch defense evasion fast.',
    intro: [
      'A sudden drop in security alerts rarely means threat actors left the tenant. More often, an intruder quietly silenced the alarm—disabling Exchange mailbox auditing, pausing a Sentinel scheduled query, or inserting a sweeping alert suppression rule.',
      'Monitoring changes to your own security control plane turns silent blinding attempts into high-priority meta-detections.'
    ],
    deepDive: [
      'Cover all three control planes inside Microsoft 365 environments: Sentinel analytic rules in AzureActivity (Microsoft.SecurityInsights/alertRules/delete or write with enabled=false), Defender alert tuning/suppression rules in CloudAppEvents, and Exchange audit tampering in OfficeActivity (Set-AdminAuditLogConfig, Set-Mailbox -AuditEnabled $false).',
      'Always evaluate sudden zero-volume drops across core ingestion tables using series_decompose_anomalies(Anomalies == -1) as a backup catch for broken connectors.'
    ],
    scenario: [
      'During a simulated red-team test at contoso-demo.invalid, an operator disables a Sentinel analytic rule monitoring inbox forwarding and turns off mailbox auditing on one executive mailbox. Meta-detection KQL surfaces both edits within five minutes from AzureActivity and OfficeActivity.'
    ],
    fieldTable: [
      ['AzureActivity.OperationNameValue', 'Microsoft.SecurityInsights/alertRules/delete or write', 'Flags disabled or deleted Sentinel rules'],
      ['OfficeActivity.Operation', 'Set-Mailbox, Set-AdminAuditLogConfig, Remove-*Policy', 'Detects mailbox audit bypass or policy drops'],
      ['Properties.enabled', 'Boolean flag inside alert rule ARM template write', 'False indicates a paused live detection'],
      ['Caller / UserId', 'Admin or automation account altering security controls', 'Must match authorized change ticket'],
      ['ClientIPAddress', 'Source IP submitting the defense alteration', 'Unusual non-PAW IP escalates immediately']
    ],
    comparisonTitle: 'Authorized Detection Tuning vs. Control-Plane Tampering',
    comparisonHeaders: ['Signal', 'Normal SOC Maintenance', 'Suspected Defense Evasion'],
    comparisonRows: [
      ['Actor / Origin', 'SOC engineer via CI/CD or PAW', 'Unexpected admin account or foreign IP'],
      ['Change Pattern', 'Scoped exclusion PR with linked ticket', 'Bulk disabling of rules or audit logging'],
      ['Timing', 'Planned change window', 'Off-hours paired with anomalous sign-in']
    ],
    jsonTitle: 'Representative Sentinel Rule Tampering Event',
    jsonSample: '{\n  "TimeGenerated": "2026-12-13T22:15:00Z",\n  "OperationNameValue": "MICROSOFT.SECURITYINSIGHTS/ALERTRULES/DELETE",\n  "ActivityStatusValue": "Success",\n  "Caller": "ops.admin@contoso-demo.invalid",\n  "CallerIpAddress": "203.0.113.205",\n  "Resource": "BEC-InboxRule-Alert"\n}',
    jsonWalkthrough: [
      'Even if the attacker later deletes their inbox rule cleanly, deleting BEC-InboxRule-Alert leaves an immutable control-plane record in AzureActivity.',
      'Deploying detections-as-code via Git makes restoring deleted rules and spotting drift effortless.'
    ],
    commandTitle: 'KQL Query: Deleted/Disabled Sentinel Rules & Audit Disabling',
    commandSample: 'let SentinelTamper = AzureActivity\n| where TimeGenerated >= ago(14d) and ActivityStatusValue == "Success"\n| where OperationNameValue has "MICROSOFT.SECURITYINSIGHTS/ALERTRULES/"\n| where OperationNameValue has "DELETE" or tostring(Properties) has "\\"enabled\\":false"\n| project TimeGenerated, Source = "AzureActivity", Actor = Caller, IP = CallerIpAddress, Action = OperationNameValue, Target = _ResourceId;\nlet M365Tamper = OfficeActivity\n| where TimeGenerated >= ago(14d)\n| where Operation in ("Set-AdminAuditLogConfig", "Remove-TransportRule", "Disable-TransportRule", "Remove-TenantAllowBlockListItems") or (Operation == "Set-Mailbox" and Parameters has "AuditEnabled" and Parameters has "False")\n| project TimeGenerated, Source = "OfficeActivity", Actor = UserId, IP = replace_regex(ClientIP, @":\\d+$", ""), Action = Operation, Target = tostring(ObjectId);\nunion SentinelTamper, M365Tamper\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'Source         Actor                          IP             Action                                          Target\n-------------- ------------------------------ -------------- ----------------------------------------------- ------------------\nAzureActivity  ops.admin@contoso-demo.invalid 203.0.113.205  MICROSOFT.SECURITYINSIGHTS/ALERTRULES/DELETE    BEC-InboxRule-Alert',
    triageSteps: [
      'Deploy the unified AzureActivity + OfficeActivity tamper query as a high-severity Sentinel alert.',
      'Validate every disabled rule, removed transport rule, or AuditEnabled=False event against ITSM change control.',
      'Restore unauthorized deletions immediately from Git/detections-as-code repository.',
      'Audit the Actor identity via Entra SigninLogs and AuditVane (AV-011/AV-012) to verify potential account takeover.'
    ],
    verificationChecklist: [
      'Mailbox audit logging remains enabled org-wide with no AuditEnabled=False overrides.',
      'Critical Sentinel rules run via source-controlled deployment rather than ad-hoc portal edits.',
      'Companion ingestion-drop rule monitors Anomalies == -1 on core tables.'
    ],
    pitfalls: [
      'CI/CD deployment pipelines updating Sentinel rules routinely emit write operations; filter approved deployment Service Principals only when source IPs match authorized runners.',
      'AzureActivity uses uppercase OperationNameValue strings in many workspaces, so match case-insensitively or uppercase explicitly.'
    ],
    faqs: [
      { q: 'Can admins disable Microsoft 365 auditing completely?', a: 'Unified Audit Logging can be altered with global rights, and per-mailbox AuditEnabled overrides can suppress specific actions—making audit-config alerts critical.' },
      { q: 'Where do Defender XDR suppression rule changes appear?', a: 'Review Defender XDR Audit/CloudAppEvents logs alongside portal action logs when Defender security settings are tuned.' },
      { q: 'Why alert on Remove-TransportRule?', a: 'Removing security mail-flow rules (such as external banner warnings or DLP blocks) lets phishing or data leaks bypass defenses quietly.' }
    ],
    relatedSlugs: ['defender-tabl-allow-block-list-auditing', 'kql-series-decompose-anomalies-m365', 'defender-xdr-custom-detection-guide']
  },
  {
    slug: 'defender-xdr-custom-detection-guide',
    layoutVariant: 'walkthrough',
    seoTitle: 'XDR Custom Detection Rules Best Practice',
    title: 'Authoring Reliable Microsoft Defender XDR Custom Detection Rules in KQL',
    description: 'Design fast, non-failing Microsoft Defender XDR Custom Detection rules with required ReportId columns, lookback windows, and impacted entities.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'Defender XDR custom detection rules',
    mitreId: 'TA0006',
    relatedRules: ['AV-001', 'AV-005', 'AV-009'],
    readTime: '7 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Microsoft Defender XDR Custom Detection rules turn Advanced Hunting KQL queries into scheduled automated alerts with zero Sentinel ingestion cost—provided your query outputs Timestamp, ReportId, and at least one entity identifier (AccountUpn, NetworkMessageId, RemoteIP, DeviceId, or SHA256). Avoid summarize dropping ReportId and align lookback windows cleanly with rule execution frequency.',
    intro: [
      'Many SOC teams rebuild every Defender query inside Microsoft Sentinel even when the required tables—EmailEvents, UrlClickEvents, CloudAppEvents, and IdentityLogonEvents—already sit natively in Defender XDR at zero extra ingestion fee.',
      'Custom Detection rules execute directly inside XDR, generate native alerts linked to Defender incidents, and trigger optional automated response actions once you satisfy a few strict schema requirements.'
    ],
    deepDive: [
      'The single biggest blocker when saving a Custom Detection rule is missing ReportId or Timestamp after a summarize statement. Fix this cleanly by using summarize arg_max(Timestamp, ReportId, ...) or joining summarized hits back onto raw rows so every alert retains an exact immutable event reference.',
      'Notice scheduling cadence: near-real-time (NRT) rules operate only on single-table queries without joins or complex aggregations, while hourly/3-hour/12-hour schedules support full multi-table EmailEvents + UrlClickEvents correlations.'
    ],
    scenario: [
      'An engineer at contoso-demo.invalid converts an ad-hoc UrlClickEvents warning-bypass hunt into an hourly Custom Detection rule. Preserving Timestamp, ReportId, and AccountUpn turns passive manual hunting into automated incident creation plus direct user-session review.'
    ],
    fieldTable: [
      ['Timestamp', 'Required UTC event timestamp column', 'Used to track lookback deduplication cleanly'],
      ['ReportId', 'Required unique event identifier per row', 'Missing ReportId blocks rule creation'],
      ['AccountUpn / DeviceId / SHA256', 'Entity mapping columns for incident graph', 'Drives automated remediation & alert grouping'],
      ['Execution Frequency (NRT / 1h / 3h)', 'How often XDR runs the KQL rule', 'NRT forbids joins and complex aggregations'],
      ['Alert Suppression / Grouping', 'Controls deduplication across repeat fires', 'Stops single bursts creating 100 alerts']
    ],
    comparisonTitle: 'Defender XDR Custom Detections vs. Sentinel Analytics Rules',
    comparisonHeaders: ['Attribute', 'Defender XDR Custom Detection', 'Sentinel Scheduled Rule'],
    comparisonRows: [
      ['Ingestion Cost', 'Zero extra (uses native XDR tables)', 'Requires Log Analytics table ingestion'],
      ['Retention Lookback', 'Max 30 days inside XDR', '90 days to multi-year in Sentinel'],
      ['Automated Response', 'Built-in XDR device/email/user actions', 'SOAR Logic Apps / Playbooks']
    ],
    jsonTitle: 'Required Custom Detection Output Column Structure',
    jsonSample: '{\n  "Timestamp": "2026-12-14T15:10:00Z",\n  "ReportId": "rep-99887766-1122-3344-5566-778899aabbcc",\n  "AccountUpn": "fin.lead@contoso-demo.invalid",\n  "IPAddress": "198.51.100.51",\n  "ActionType": "UrlBlocked",\n  "NetworkMessageId": "f4c1a902-7b31-4e92-8d10-001122334455"\n}',
    jsonWalkthrough: [
      'Retaining Timestamp, ReportId, and key entity columns (AccountUpn, IPAddress, NetworkMessageId) unlocks both Defender incident correlation and one-click email/user remediation.',
      'Project only meaningful entity fields at the end so custom alert titles can interpolate dynamic values cleanly.'
    ],
    commandTitle: 'KQL Query: Custom-Detection-Ready Safe Links Click Bypass Rule',
    commandSample: 'UrlClickEvents\n| where Timestamp >= ago(2h)\n| where IsClickedThrough == true and ThreatTypes has_any ("Phish", "Malware")\n| project Timestamp, ReportId, AccountUpn, IPAddress, Workload, ActionType, ThreatTypes, Url, NetworkMessageId\n| order by Timestamp desc',
    commandOutputTitle: 'Sample Rule Output Preview',
    commandOutputSample: 'Timestamp            ReportId     AccountUpn                   Workload ThreatTypes\n-------------------- ------------ ---------------------------- -------- -----------\n2026-12-14T15:10:00Z rep-9988...  fin.lead@contoso-demo.invalid Teams   Phish',
    triageSteps: [
      'Start every Custom Detection query with a narrow filter matching the schedule frequency (e.g., ago(2h) for hourly runs to cover late arrivals).',
      'Ensure Timestamp, ReportId, and at least one entity identifier survive into the final project stage.',
      'Map entity columns carefully inside the wizard (Impacted User, IP, Email) and pick Alert category and Severity.',
      'Test for 7 days in alert-only mode before enabling any automated user-compromise or device-isolation action.'
    ],
    verificationChecklist: [
      'Rule passes Advanced Hunting syntax check and returns Timestamp + ReportId + Entity columns.',
      'Zero unintended duplicate alerts flood incident queues after overlapping schedule windows.',
      'Documented runbook links explain analyst steps and AuditVane offline escalation.'
    ],
    pitfalls: [
      'Remember summarizing rows drops ReportId unless you include arg_max(Timestamp, ReportId, ...) or pass take_any(ReportId) explicitly.',
      'Avoid enabling automatic "Disable user" actions on broad behavioral hunts until months of false-positive metrics validate near-zero error.'
    ],
    faqs: [
      { q: 'Why do Custom Detection rules require ago(2h) on a 1h schedule?', a: 'XDR handles minor ingestion latency by running slightly overlapping lookbacks while deduplicating already-alerted ReportIds automatically.' },
      { q: 'Can Custom Detections reference Sentinel tables?', a: 'Only if unified Defender XDR-Sentinel onboarding merges workspace tables into the Defender portal; otherwise keep XDR queries strictly on native Defender tables.' },
      { q: 'What triggers NRT rule rejection?', a: 'NRT rules forbid cross-table joins, union operators, externaldata lookups, and summarize aggregations.' }
    ],
    relatedSlugs: ['defender-urlclickevents-safelinks-kql', 'kql-defender-alert-suppression-abuse', 'graph-security-hunting-api-automation']
  },
  {
    slug: 'sentinel-watchlists-vip-asn-triage',
    layoutVariant: 'playbook',
    seoTitle: 'Sentinel Watchlists for VIP & ASN Triage',
    title: 'Enriching M365 KQL Detections with Microsoft Sentinel Watchlists',
    description: 'Centralize VIP accounts, approved corporate VPN CIDRs, and trusted ASNs using Microsoft Sentinel Watchlists and _GetWatchlist() in KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'Sentinel Watchlists KQL',
    mitreId: 'TA0006',
    relatedRules: ['AV-006', 'AV-009', 'AV-011'],
    readTime: '6 min read',
    published: '2026-12-14',
    updated: '2026-12-16',
    directAnswer: 'Microsoft Sentinel Watchlists decouple volatile operational lists—executive VIP accounts, approved VPN CIDRs, partner domains, and known ASNs—from your KQL analytic rules. Querying _GetWatchlist("Name") lets SOC analysts add an approved travel exemption or office subnet in one CSV upload without modifying, reviewing, or redeploying dozens of production KQL detection queries.',
    intro: [
      'Hardcoding executive email addresses, trusted ASNs, and office IPs directly inside 35 different Sentinel rules guarantees configuration drift. Every time someone joins the leadership team or an office switches ISPs, engineers miss half the rules and create blind spots or false-positive floods.',
      'Sentinel Watchlists centralize that contextual truth into reusable lookup tables invoked directly via _GetWatchlist() inside any KQL query or workbook.'
    ],
    deepDive: [
      'Always materialize Watchlists once at the top of a query (let VIPs = _GetWatchlist("VIP_Users") | project NormUser = tolower(UserPrincipalName);) before joining against high-volume tables like SigninLogs or OfficeActivity. Keep SearchKey lowercased so lookups stay fast and case-insensitive.',
      'Combine VIP Watchlists with RiskLevel or Off-Hours filters to bump incident severity dynamically—promoting ordinary medium hits on finance/executive accounts straight to urgent High triage.'
    ],
    scenario: [
      'After adding a new CFO to the VIP_Users Watchlist at contoso-demo.invalid, every existing BEC, impossible-travel, and MFA-change Sentinel rule immediately applies elevated scoring with zero code edits. One late-night foreign login hits High severity within minutes.'
    ],
    fieldTable: [
      ['_GetWatchlist("Alias")', 'Loads rows from Sentinel Watchlist dynamically', 'Materialize once inside a let statement'],
      ['SearchKey', 'Indexed lookup column defined during upload', 'Always store lowercase UPN or CIDR prefix'],
      ['VIP_Users Watchlist', 'Executives, Finance approvers, Tier-0 admins', 'Drives severity boosting & tight MFA alerts'],
      ['Corp_CIDRs Watchlist', 'Approved office, VPN, and SASE exit subnets', 'Feeds ipv4_is_in_any_range cleanly'],
      ['Trusted_ASNs Watchlist', 'Expected ISP/cloud provider AS numbers', 'Cuts noise on legitimate SaaS & travel hubs']
    ],
    comparisonTitle: 'Hardcoded KQL Arrays vs. Sentinel Watchlists',
    comparisonHeaders: ['Maintenance Task', 'Hardcoded Arrays in Rules', 'Sentinel Watchlists'],
    comparisonRows: [
      ['Add New Office CIDR', 'Edit and redeploy 20+ rules manually', 'Update 1 Watchlist row immediately'],
      ['Audit Who Is Exempt', 'Grep across dozens of KQL files', 'Inspect single CSV table with Owner column'],
      ['Change Risk Scoring', 'Modify rule logic directly', 'Adjust Tier column dynamically (High/Exec)']
    ],
    jsonTitle: 'Representative VIP_Users Watchlist Row',
    jsonSample: '{\n  "SearchKey": "cfo@contoso-demo.invalid",\n  "UserPrincipalName": "cfo@contoso-demo.invalid",\n  "Department": "Finance",\n  "RiskTier": "Critical",\n  "Owner": "IAM-Team"\n}',
    jsonWalkthrough: [
      'Storing SearchKey lowercased ensures consistent joins against normalized tolower(UserPrincipalName) columns across both SigninLogs and OfficeActivity.',
      'Adding an Owner and RiskTier column lets playbooks route incidents cleanly to executive response contacts.'
    ],
    commandTitle: 'KQL Query: Boosting SigninLogs Risk Scoring with VIP Watchlist',
    commandSample: 'let VIPs = _GetWatchlist("VIP_Users")\n| project NormUser = tolower(UserPrincipalName), RiskTier;\nSigninLogs\n| where TimeGenerated >= ago(24h) and ResultType == "0"\n| extend NormUser = tolower(UserPrincipalName)\n| join kind=inner VIPs on NormUser\n| where RiskLevelDuringSignIn in ("medium", "high") or ConditionalAccessStatus == "notApplied"\n| project TimeGenerated, UserPrincipalName, RiskTier, IPAddress, Location, AppDisplayName, RiskLevelDuringSignIn, ConditionalAccessStatus\n| order by TimeGenerated desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'UserPrincipalName        RiskTier IPAddress      Location RiskLevelDuringSignIn\n------------------------ -------- -------------- -------- ---------------------\ncfo@contoso-demo.invalid Critical 198.51.100.166 NL       high',
    triageSteps: [
      'Create core Watchlists: VIP_Users, Corp_CIDRs, BreakGlass_Accounts, and Approved_OAuth_Apps.',
      'Include Owner, Ticket, and ExpirationDate columns on every exemption row to prevent permanent stale allowlists.',
      'Refactor existing Sentinel rules to load Watchlists in let statements rather than hardcoded dynamic arrays.',
      'Schedule a quarterly Watchlist hygiene audit verifying zero former employees or decommissioned subnets remain exempt.'
    ],
    verificationChecklist: [
      'Watchlist SearchKeys match lowercase normalized formats cleanly.',
      'Every exemption row carries an owner and review date.',
      'High-volume queries call _GetWatchlist once and use inner/leftanti joins cleanly.'
    ],
    pitfalls: [
      'Sentinel Watchlists cap row counts and sizes—never load giant 500,000-row threat-intel feeds into Watchlists; use Microsoft Sentinel Threat Intelligence connectors instead.',
      'Check column name casing returned by _GetWatchlist() carefully; typos silently return empty joins if not tested interactively.'
    ],
    faqs: [
      { q: 'Are Sentinel Watchlists free to store?', a: 'Up to workspace quota limits (normally large CSVs within Sentinel Watchlist limits), Watchlist data ingests cleanly without charging daily analytics ingestion per row.' },
      { q: 'Can Watchlists feed ipv4_is_in_any_range?', a: 'Yes—convert the Subnet column into a dynamic array via toscalar(_GetWatchlist("Corp_CIDRs") | summarize make_set(Subnet)).' },
      { q: 'How often should VIP Watchlists sync?', a: 'Sync weekly or automatically via Logic App querying Entra dynamic security groups (e.g., Executives and Tier-0 Admins).' }
    ],
    relatedSlugs: ['kql-ipv4-cidr-filtering-entra-signin', 'sentinel-behavioranalytics-ueba-kql', 'kql-pim-off-hours-activation-hunting']
  },
  {
    slug: 'sentinel-dcr-transform-m365-cost-guide',
    layoutVariant: 'reference',
    seoTitle: 'Sentinel DCR Filtering Cost Optimization',
    title: 'Cutting Sentinel M365 Log Ingestion Costs with DCR KQL Transformations',
    description: 'Trim noisy AADNonInteractiveUserSignInLogs and OfficeActivity telemetry at ingestion using Sentinel Data Collection Rule KQL transforms safely.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'Sentinel DCR transform KQL',
    mitreId: 'TA0006',
    relatedRules: ['AV-003', 'AV-006', 'AV-010'],
    readTime: '8 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Data Collection Rule (DCR) ingestion-time KQL transformations let Microsoft Sentinel drop low-value diagnostic rows or trim bulky unused JSON blobs before data bills against Log Analytics storage. Apply conservative filters to noisy tables like AADNonInteractiveUserSignInLogs and OfficeActivity while preserving ResultType errors, risky events, external IPs, and security-critical audit operations for incident response.',
    intro: [
      'Ingesting unfiltered AADNonInteractiveUserSignInLogs and verbose SharePoint chatter easily consumes half of an enterprise Sentinel budget—most of it healthy ResultType == "0" background refreshes from corporate office IPs.',
      'Rather than blindly disabling vital security tables (blinding AiTM and token-replay hunts), ingestion-time DCR KQL transforms drop routine zero-signal volume safely while retaining every high-value forensic field.'
    ],
    deepDive: [
      'Remember DCR transform KQL supports a restricted subset of operators: where, extend, project, project-away, parse_json, and simple string functions—no joins, summarize, or external Watchlist lookups. Always test transforms against 7 days of historical data first to quantify exact GB dropped.',
      'Better than dropping entire rows indiscriminately: strip bloated unused JSON columns or route bulk archival events to Basic/Auxiliary log tiers where search-only compliance retention suffices at lower cost.'
    ],
    scenario: [
      'At contoso-demo.invalid, AADNonInteractiveUserSignInLogs hits 28 GB/day. Introducing a conservative DCR transform dropping redundant empty-error corporate health-probe refreshes—plus trimming unused legacy debug strings—cuts ingestion 38% while keeping 100% of external IPs, failures, and privileged user traffic intact.'
    ],
    fieldTable: [
      ['source (DCR input)', 'Reserved table reference inside DCR transform KQL', 'Every ingestion transform starts from source'],
      ['where filter', 'Drops low-value rows prior to billing', 'Keep ALL failures, risks & non-corp IPs'],
      ['project-away', 'Removes unnecessary high-byte unused columns', 'Trims storage without losing row visibility'],
      ['Basic / Auxiliary tier', 'Low-cost log tier for rare forensic search', 'Great fallback instead of dropping data outright'],
      ['50% billing threshold', 'Workspace transform billing nuance', 'Check current Azure Monitor DCR pricing terms']
    ],
    comparisonTitle: 'Cost Control Options for High-Volume M365 Tables',
    comparisonHeaders: ['Option', 'Forensic Completeness', 'Best Fit'],
    comparisonRows: [
      ['Disable Table Completely', 'Severe blind spot (loses AiTM replay)', 'Never recommended for Entra tables'],
      ['DCR KQL Filtering/Trimming', 'High (preserves risky & external rows)', 'Analytics tier cost control'],
      ['Auxiliary / Basic Log Tier', 'Full raw retention for IR search', 'Compliance & rare retroactive hunting']
    ],
    jsonTitle: 'Representative Safe DCR Transformation Scope',
    jsonSample: '{\n  "Table": "AADNonInteractiveUserSignInLogs",\n  "BeforeDailyGB": 28.4,\n  "AfterDailyGB": 17.6,\n  "DroppedTraffic": "Healthy automated tenant probes only",\n  "Preserved100Pct": ["All non-zero ResultType", "All non-corp IPs", "All risky/CA events", "All VIP accounts"]\n}',
    jsonWalkthrough: [
      'Never drop external IP rows or any non-zero ResultType during cost optimization—token-replay compromises live precisely inside those records.',
      'Documenting Preserved100Pct criteria gives auditors confidence that cost savings did not degrade detection coverage.'
    ],
    commandTitle: 'KQL Example: Conservative DCR Ingestion Transform Query',
    commandSample: 'source\n| where ResultType != "0"\n    or RiskLevelDuringSignIn in ("low", "medium", "high")\n    or ConditionalAccessStatus != "success"\n    or not(coalesce(ipv4_is_in_any_range(IPAddress, dynamic(["192.0.2.0/24"])), false))\n| project-away AuthenticationProcessingDetails',
    commandOutputTitle: 'Sample Dry-Run Impact Estimate',
    commandOutputSample: 'Metric               Value\n-------------------- --------\nDailyRowsBefore      18.2M\nDailyRowsAfter       11.3M\nEstimatedSavingsPct  38.0%',
    triageSteps: [
      'Profile daily GB by table and Operation/AppDisplayName inside Sentinel Usage and AADNonInteractiveUserSignInLogs before filtering.',
      'Estimate drop percentage across 7 historical days using the exact DCR KQL expression.',
      'Confirm zero scheduled analytics rules depend on any dropped column or filtered row category.',
      'Keep full raw exports available via Entra diagnostic archive to Blob Storage for cheap AuditVane offline forensics.'
    ],
    verificationChecklist: [
      'Zero non-zero ResultType, risky sign-in, or external IP rows are dropped by DCR filters.',
      'Transform query uses only supported ingestion-time KQL operators.',
      'Archived raw JSON lands in immutable Blob Storage for rare long-tail IR review.'
    ],
    pitfalls: [
      'Dropping too aggressively destroys baseline volume needed by series_decompose_anomalies and UEBA BehaviorAnalytics—document exclusions carefully.',
      'Remember DCR transform filtering runs permanently at ingestion: dropped rows cannot be recovered inside Sentinel later unless archived separately to Azure Storage.'
    ],
    faqs: [
      { q: 'Can DCR transforms use _GetWatchlist or join?', a: 'No, ingestion-time transforms operate row-by-row in streaming pipelines and forbid joins, Watchlists, summarize, and union.' },
      { q: 'Should I drop all corporate IP AADNonInteractive rows?', a: 'Never! Compromised laptops or inside-network proxies sit on corporate CIDRs—preserve non-zero errors, risky events, and high-privilege accounts always.' },
      { q: 'What is the cheapest backup safety net?', a: 'Dual-stream raw Entra JSON logs to low-cost Azure Blob Archive storage so AuditVane can analyze untouched evidence offline if needed.' }
    ],
    relatedSlugs: ['sentinel-aadnoninteractive-signin-kql', 'kql-ipv4-cidr-filtering-entra-signin', 'kql-series-decompose-anomalies-m365']
  },
  {
    slug: 'graph-security-hunting-api-automation',
    layoutVariant: 'playbook',
    seoTitle: 'Graph Security Hunting API Automation',
    title: 'Automating Defender XDR KQL Hunts via Graph Security runHuntingQuery API',
    description: 'Automate scheduled Microsoft Defender XDR KQL hunts programmatically using Microsoft Graph POST /v1.0/security/runHuntingQuery safely.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'Graph runHuntingQuery API',
    mitreId: 'TA0006',
    relatedRules: ['AV-001', 'AV-005', 'AV-006'],
    readTime: '7 min read',
    published: '2026-12-15',
    updated: '2026-12-17',
    directAnswer: 'Microsoft Graph endpoint POST /v1.0/security/runHuntingQuery executes Defender XDR Advanced Hunting KQL queries programmatically and returns structured schema and results JSON arrays. Use least-privilege ThreatHunting.Read.All permissions, paginate or slice time windows to avoid 100,000-row limits, and enforce retry backoff on HTTP 429 throttling when automating recurring blue-team hunts.',
    intro: [
      'Running manual KQL queries in the Defender portal works well during interactive triage, yet repeatable threat-hunting checks, ticket enrichment bots, and compliance snapshots benefit hugely from clean API automation.',
      'Microsoft Graph unifies Defender XDR hunting behind /v1.0/security/runHuntingQuery—replacing legacy standalone Defender API endpoints with standardized Entra OAuth tokens.'
    ],
    deepDive: [
      'Grant only ThreatHunting.Read.All application permission (with strict secret/certificate management via Managed Identity or Key Vault) and obey API quotas: roughly 45 requests per minute and up to 100,000 rows per response. Queries returning huge payloads should summarize inside KQL or slice Timestamp into hourly chunks.',
      'Parse HTTP 429 responses cleanly by honoring the Retry-After header rather than hammering the endpoint in tight loops during morning SOC batch runs.'
    ],
    scenario: [
      'An automated blue-team notebook at contoso-demo.invalid runs runHuntingQuery hourly against EmailEvents and UrlClickEvents to enrich newly opened Jira tickets with blast-radius counts—cutting manual SOC copy-paste time from 12 minutes to zero without granting broad read/write admin roles.'
    ],
    fieldTable: [
      ['POST /v1.0/security/runHuntingQuery', 'Unified Graph Security hunting execution endpoint', 'Accepts JSON body {"Query": "..."}'],
      ['ThreatHunting.Read.All', 'Least-privilege Graph API permission scope', 'Enables read-only KQL execution'],
      ['schema / results', 'Response JSON keys describing columns and rows', 'Validate schema types before ingesting downstream'],
      ['HTTP 429 + Retry-After', 'Rate-limit response signaling throttle backoff', 'Pause script cleanly for indicated seconds'],
      ['timespan / query slicing', 'Prevents 100,000-row / timeout truncation', 'Use ago(1h) or summarize inside KQL']
    ],
    comparisonTitle: 'Interactive Portal vs. Graph runHuntingQuery API',
    comparisonHeaders: ['Method', 'Best Use Case', 'Operational Limit'],
    comparisonRows: [
      ['Defender Portal UI', 'Interactive pivoting & ad-hoc DFIR', 'Manual analyst effort per run'],
      ['Custom Detection Rules', 'Scheduled automated alerts in XDR', 'Strict ReportId + Timestamp schema'],
      ['Graph runHuntingQuery API', 'SOAR enrichment, CSV dumps, CI tests', 'Quota caps & 100k row payload limit']
    ],
    jsonTitle: 'Representative Graph runHuntingQuery Request & Response',
    jsonSample: '{\n  "endpoint": "https://graph.microsoft.com/v1.0/security/runHuntingQuery",\n  "request": { "Query": "EmailEvents | where Timestamp >= ago(1h) | count" },\n  "response": {\n    "schema": [{ "name": "Count", "type": "Int64" }],\n    "results": [{ "Count": 412 }]\n  }\n}',
    jsonWalkthrough: [
      'Sending a minimal JSON body with the single key Query executes the KQL inside Defender XDR and returns clean typed JSON results ready for enrichment or CSV export.',
      'Checking schema arrays first protects downstream parsers whenever KQL column aliases change.'
    ],
    commandTitle: 'PowerShell Example: Safe Read-Only Graph Hunting Query Call',
    commandSample: '$body = @{ Query = "UrlClickEvents | where Timestamp >= ago(1h) and IsClickedThrough == true | project Timestamp, AccountUpn, Workload, ThreatTypes, IPAddress | take 100" } | ConvertTo-Json\n$resp = Invoke-MgGraphRequest -Method POST -Uri "https://graph.microsoft.com/v1.0/security/runHuntingQuery" -Body $body -ContentType "application/json"\n$resp.results | Export-Csv .\\ClickBypasses.csv -NoTypeInformation',
    commandOutputTitle: 'Sample Console Output Preview',
    commandOutputSample: 'Timestamp            AccountUpn                   Workload ThreatTypes IPAddress\n-------------------- ---------------------------- -------- ----------- -------------\n2026-12-15T14:02:10Z eng.lead@contoso-demo.invalid Teams   Phish       198.51.100.91',
    triageSteps: [
      'Register an isolated Entra app or Managed Identity holding read-only ThreatHunting.Read.All permission.',
      'Constrain every automated KQL query with tight Timestamp bounds and explicit project lists.',
      'Implement exponential backoff on HTTP 429 and log API query durations to detect timeouts early.',
      'Handle exported CSV outputs safely using formula-injection neutralization (matching AuditVane export behavior).'
    ],
    verificationChecklist: [
      'App identity holds only ThreatHunting.Read.All with zero unnecessary Mail or Directory write scopes.',
      'Credentials rely on Managed Identity or rotated certificates stored securely rather than plaintext scripts.',
      'Large queries paginate or aggregate cleanly below 100,000 rows.'
    ],
    pitfalls: [
      'Embedding untrusted user strings (e.g., ticket text or subjects) directly inside KQL strings creates KQL query injection bugs—sanitize inputs strictly or pass static allowlisted values.',
      'Legacy api.securitycenter.microsoft.com endpoints are being deprecated in favor of unified Graph Security API endpoints.'
    ],
    faqs: [
      { q: 'Does runHuntingQuery support Sentinel tables?', a: 'It targets Defender XDR Advanced Hunting tables; query Sentinel Log Analytics workspaces via the Azure Monitor Logs Query API instead.' },
      { q: 'Can I pass 30-day lookbacks via API?', a: 'Yes, though heavy 30-day unaggregated scans easily hit timeout or row limits—prefer summarized KQL or sliced daily batches.' },
      { q: 'Is there an Audit Trail of API hunting queries?', a: 'Graph token usage logs inside AADServicePrincipalSignInLogs, so monitor the automation app KeyId and egress IP strictly.' }
    ],
    relatedSlugs: ['defender-xdr-custom-detection-guide', 'sentinel-aadserviceprincipal-signin-kql', 'defender-threat-explorer-export-guide']
  },
  {
    slug: 'defender-safe-attachments-audit-kql',
    layoutVariant: 'hunting',
    seoTitle: 'Safe Attachments Detonation Audit KQL',
    title: 'Auditing Safe Attachments Detonation Delays and Outcomes with KQL',
    description: 'Audit Defender Safe Attachments scanning verdicts, Dynamic Delivery gaps, and detonation bypasses using EmailAttachmentInfo and EmailEvents KQL.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'Safe Attachments audit KQL',
    mitreId: 'T1566',
    relatedRules: ['AV-003', 'AV-010'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'Safe Attachments detonates unfamiliar email attachments inside Defender for Office 365 sandboxes before or alongside delivery. Auditing EmailAttachmentInfo joined with EmailEvents reveals whether Malware verdicts triggered Block versus Monitor-only mode, spots risky container formats delivered without detonation verdicts, and verifies Dynamic Delivery protection across SharePoint, Teams, and Exchange.',
    intro: [
      'Organizations occasionally deploy Safe Attachments in Monitor mode during rollout—and forget to switch back to Block or Dynamic Delivery months later. When a weaponized attachment finally arrives, Defender logs the threat verdict yet still delivers the file straight to the Inbox.',
      'Running a simple KQL policy-effectiveness audit catches Monitor-mode drift, high-risk archive bypasses, and silent policy gaps instantly.'
    ],
    deepDive: [
      'Join EmailAttachmentInfo to EmailEvents on NetworkMessageId to align DetectionMethods (such as "File detonation" or "File detonation reputation") directly against DeliveryAction and DeliveryLocation.',
      'Any row where ThreatTypes has "Malware" yet DeliveryAction == "Delivered" and DeliveryLocation == "Inbox/Folder" proves a critical Safe Attachments configuration gap requiring immediate policy hardening.'
    ],
    scenario: [
      'A routine Safe Attachments audit at contoso-demo.invalid discovers 3 Malware-flagged attachments recorded with DeliveryAction == "Delivered" inside a newly acquired subsidiary group still tied to a legacy Monitor-only policy. Flipping the group to Dynamic Delivery closes the gap the same afternoon.'
    ],
    fieldTable: [
      ['DetectionMethods', 'Reveals File detonation or reputation trigger', 'Confirms Safe Attachments sandbox evaluated file'],
      ['ThreatTypes', 'Malware, Phish, or empty verdict', 'Non-empty Malware must never reach Inbox'],
      ['DeliveryAction', 'Blocked, Quarantined, Replaced, Delivered', 'Delivered on Malware signals policy misconfig'],
      ['DeliveryLocation', 'Final mailbox placement', 'Quarantine confirms effective Safe Attachments block'],
      ['FileType / FileName', 'True file format vs. claimed extension', 'Spot encrypted ZIPs bypassing detonation']
    ],
    comparisonTitle: 'Safe Attachments Policy Modes Compared',
    comparisonHeaders: ['Policy Mode', 'User Impact', 'Security Posture'],
    comparisonRows: [
      ['Monitor', 'Zero delay', 'Weak (delivers detected malware)'],
      ['Dynamic Delivery', 'Instant body; attachment held while scanning', 'Recommended balance of speed & safety'],
      ['Block', 'Holds message until scan completes', 'Strongest isolation for high-risk roles']
    ],
    jsonTitle: 'Representative Safe Attachments Detonation Audit Row',
    jsonSample: '{\n  "Timestamp": "2026-12-16T09:12:44Z",\n  "NetworkMessageId": "d445e556-f667-4a78-9b89-445566778899",\n  "FileName": "Invoice_9821.zip",\n  "FileType": "zip",\n  "ThreatTypes": "Malware",\n  "DetectionMethods": "File detonation",\n  "DeliveryAction": "Delivered",\n  "DeliveryLocation": "Inbox/Folder"\n}',
    jsonWalkthrough: [
      'DetectionMethods confirms the sandbox correctly flagged Invoice_9821.zip as Malware—yet DeliveryAction remained Delivered because of a misconfigured policy mode or bypass rule.',
      'Running this single join weekly prevents unnoticed subsidiary or exclusion drift completely.'
    ],
    commandTitle: 'KQL Query: Malware Detonation Verdicts Delivered to Inboxes',
    commandSample: 'EmailAttachmentInfo\n| where Timestamp >= ago(14d)\n| where ThreatTypes has "Malware" or DetectionMethods has "detonation"\n| join kind=inner (\n    EmailEvents\n    | where Timestamp >= ago(14d) and EmailDirection == "Inbound"\n    | project NetworkMessageId, DeliveryAction, DeliveryLocation, Subject\n) on NetworkMessageId\n| summarize Files = count(), SampleNames = make_set(FileName, 10) by DetectionMethods, ThreatTypes, DeliveryAction, DeliveryLocation\n| order by Files desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'DetectionMethods  ThreatTypes DeliveryAction DeliveryLocation Files\n----------------- ----------- -------------- ---------------- -----\nFile detonation   Malware     Delivered      Inbox/Folder     3',
    triageSteps: [
      'Run the detonation audit across 14 days and investigate every Delivered + Malware row immediately.',
      'Check Defender Safe Attachments policy scoping to locate Monitor-only policies or user/domain exclusions.',
      'Verify SharePoint, OneDrive, and Teams Safe Attachments toggle remains enabled globally.',
      'Purge delivered malicious attachments via Threat Explorer and check endpoint telemetry for matching SHA256 hashes.'
    ],
    verificationChecklist: [
      'Zero Malware detonation rows show DeliveryAction == "Delivered" to Inbox.',
      'All mailboxes reside under Dynamic Delivery or Block mode.',
      'Encrypted/password-protected archives trigger secondary warning or quarantine policies.'
    ],
    pitfalls: [
      'Note that DeliveryLocation can read Inbox/Folder when Safe Attachments Replaced strips the bad payload cleanly—verify DeliveryAction == "Replaced" vs. "Delivered" before escalating.',
      'Password-protected archives cannot be detonated inside cloud sandboxes without the password; evaluate transport rules warning or holding encrypted ZIPs separately.'
    ],
    faqs: [
      { q: 'Does Safe Attachments scan SharePoint and Teams files too?', a: 'Yes, enabling Safe Attachments for SharePoint, OneDrive, and Teams scans uploaded collaboration files asynchronously.' },
      { q: 'What is Dynamic Delivery?', a: 'Exchange delivers the email text instantly with a placeholder while Safe Attachments finishes sandbox detonation, attaching the file only once verified safe.' },
      { q: 'Why verify DetectionMethods contains detonation?', a: 'It proves sandbox execution actually ran instead of relying purely on older static hash signatures.' }
    ],
    relatedSlugs: ['defender-emailattachmentinfo-malware-kql', 'defender-emailpostdeliveryevents-zap-kql', 'defender-air-pending-actions-triage']
  },
  {
    slug: 'defender-air-pending-actions-triage',
    layoutVariant: 'playbook',
    seoTitle: 'Automated Investigation (AIR) Pending Triage',
    title: 'Tracking Pending Automated Investigation (AIR) Remediation Actions in KQL',
    description: 'Identify stalled Defender XDR Automated Investigation (AIR) remediation actions and unapproved email purges using AlertInfo and EmailPostDeliveryEvents.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'Defender AIR pending actions',
    mitreId: 'T1566',
    relatedRules: ['AV-001', 'AV-006', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-16',
    updated: '2026-12-18',
    directAnswer: 'Defender XDR Automated Investigation and Response (AIR) groups related alerts and stages remediation actions—such as soft-deleting phishing clusters or blocking URLs—yet semi-automated tenants leave those items sitting in Pending Approval indefinitely. Monitor open phishing alerts lacking corresponding AdminAction post-delivery purges to eliminate hidden unapproved remediation backlogs.',
    intro: [
      'A surprising number of SOC incidents linger exposed not because detection failed, but because Automated Investigation queued a soft-delete remediation action awaiting manual analyst approval—and the queue rolled past shift handoff unnoticed.',
      'Combining open AlertInfo/AlertEvidence telemetry with EmailPostDeliveryEvents confirms whether every confirmed phishing campaign actually achieved purge completion rather than sitting stuck in Pending Approval.'
    ],
    deepDive: [
      'Defender for Office 365 AIR generates automated investigations tied to Phish, Malware, and User-Reported alerts. While Defender Action Center surfaces pending actions visually, KQL catches the operational gap across campaigns: flagged NetworkMessageIds in AlertEvidence that never received a matching Success row in EmailPostDeliveryEvents.',
      'Regularly measuring the percentage of confirmed campaigns closed with verified purge actions validates whether semi-auto approval queues are helping or bottlenecking response.'
    ],
    scenario: [
      'An overnight phishing lure hits 22 mailboxes at contoso-demo.invalid, triggering AIR analysis that stages soft-delete pending approval. Morning KQL comparison shows 0 AdminAction/ZAP Success entries in EmailPostDeliveryEvents for those AlertEvidence NetworkMessageIds, prompting immediate approval and clearance.'
    ],
    fieldTable: [
      ['AlertEvidence.NetworkMessageId', 'Messages flagged inside active XDR alerts', 'Join key proving remediation coverage'],
      ['EmailPostDeliveryEvents.ActionTrigger', 'ZAP, AdminAction, or User remediation source', 'Absence indicates pending or missed purge'],
      ['EmailPostDeliveryEvents.ActionResult', 'Success, Error, or AlreadyDeleted', 'Non-Success leaves campaign copies readable'],
      ['AlertInfo.Severity / Title', 'Alert context driving AIR investigation', 'Prioritize High Phish/Malware alerts first'],
      ['DwellHours', 'Time since initial alert without purge', 'Targets pending approval SLA bottlenecks']
    ],
    comparisonTitle: 'Completed Purge vs. Stalled Remediation Gap',
    comparisonHeaders: ['Post-Delivery State', 'Operational Reality', 'Action Required'],
    comparisonRows: [
      ['ZAP or AdminAction == Success', 'Lure removed from user mailboxes', 'Close investigation after checking clicks'],
      ['No EmailPostDeliveryEvents row', 'Likely stuck in AIR pending approval or ignored', 'Approve Action Center purge immediately'],
      ['ActionResult == Error', 'Automated removal failed technically', 'Manual Threat Explorer soft/hard delete']
    ],
    jsonTitle: 'Representative Unpurged Alert Evidence Gap',
    jsonSample: '{\n  "AlertId": "al-55443322-1100-4abc-8def-998877665544",\n  "Title": "Email reported by user as malware or phish",\n  "NetworkMessageId": "e556f667-a778-4b89-8c90-556677889900",\n  "PostDeliveryAction": "NoneRecorded",\n  "ActionCenterStatus": "PendingApprovalCheckRequired",\n  "AgeHours": 9.4\n}',
    jsonWalkthrough: [
      'Comparing AlertEvidence against EmailPostDeliveryEvents exposes an age gap of 9.4 hours with zero recorded remediation—turning a silent Action Center backlog into a concrete alert.',
      'Checking UrlClickEvents for the same NetworkMessageId reveals whether delay led to credential exposure.'
    ],
    commandTitle: 'KQL Query: Flagged Email Alerts Missing Verified Post-Delivery Purge',
    commandSample: 'let FlaggedMsgs = AlertEvidence\n| where Timestamp >= ago(7d) and EntityType == "MailMessage" and isnotempty(NetworkMessageId)\n| join kind=inner (\n    AlertInfo | where Timestamp >= ago(7d) and Category has_any ("InitialAccess", "Malware", "Phishing") | summarize arg_max(Timestamp, *) by AlertId\n) on AlertId\n| project AlertTime = Timestamp, AlertId, Title, Severity, NetworkMessageId, AccountUpn;\nFlaggedMsgs\n| join kind=leftanti (\n    EmailPostDeliveryEvents | where Timestamp >= ago(7d) and ActionResult == "Success"\n) on NetworkMessageId\n| extend AgeHours = round(datetime_diff("minute", now(), AlertTime) / 60.0, 1)\n| where AgeHours >= 1.0\n| order by AgeHours desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'AlertId       Title                                      AgeHours AccountUpn\n------------- ------------------------------------------ -------- ----------------------------\nal-55443322.. Email reported by user as malware or phish 9.4      sales@contoso-demo.invalid',
    triageSteps: [
      'Run the leftanti gap query during every SOC shift handoff to spot stalled remediation backlogs.',
      'Open matching AlertIds inside Defender Action Center and approve or reject pending AIR actions.',
      'Verify non-zero UrlClickEvents for every message that lingered unpurged longer than 1 hour.',
      'Evaluate transitioning low-risk phishing soft-delete actions to Full Automation once false positives drop.'
    ],
    verificationChecklist: [
      'Action Center pending queue holds zero aged confirmed Phish or Malware deletions.',
      'Automated remediation approval permissions align strictly to trained SOC responders.',
      'Verified click-exposure checks completed for delayed purges.'
    ],
    pitfalls: [
      'Messages already blocked pre-delivery (Quarantined before hitting Inbox) do not trigger EmailPostDeliveryEvents; filter FlaggedMsgs via EmailEvents DeliveryLocation == "Inbox/Folder" to eliminate false gaps.',
      'Benign user-reported newsletters closed as false positive naturally lack purge actions—exclude closed benign AlertIds when automating shift reports.'
    ],
    faqs: [
      { q: 'Why use leftanti join here?', a: 'A leftanti join returns only flagged AlertEvidence messages that have ZERO matching Success rows in EmailPostDeliveryEvents—highlighting pure remediation gaps.' },
      { q: 'Is Full Automation safe for email soft-delete?', a: 'Soft-delete moves mail to Recoverable Items where admins can restore false positives easily, making it safer than hard-delete for automation.' },
      { q: 'Where can I inspect full AIR logs interactively?', a: 'Open Defender portal Actions & submissions -> Action center to inspect Pending, History, and full entity evidence graphs.' }
    ],
    relatedSlugs: ['defender-emailpostdeliveryevents-zap-kql', 'defender-alertinfo-alertevidence-kql', 'defender-safe-attachments-audit-kql']
  },
  {
    slug: 'defender-threat-explorer-export-guide',
    layoutVariant: 'reference',
    seoTitle: 'Threat Explorer Bulk Export Forensics',
    title: 'Defender Threat Explorer Bulk CSV Export and Offline Triage Workflow',
    description: 'Export clean Microsoft Defender Threat Explorer email campaigns as CSVs, verify row caps, and pivot safely with KQL and offline AuditVane.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'Threat Explorer export forensics',
    mitreId: 'T1566',
    relatedRules: ['AV-001', 'AV-007', 'AV-012'],
    readTime: '6 min read',
    published: '2026-12-17',
    updated: '2026-12-19',
    directAnswer: 'Microsoft Defender Threat Explorer exports email headers, verdicts, URLs, and attachments directly into CSV files for legal preservation, vendor reporting, and offline analysis. Watch Explorer export caps carefully (slice date filters when exceeding portal row limits), strip Excel formula hazards before sharing spreadsheets, and verify complete campaign scope using parallel EmailEvents KQL queries.',
    intro: [
      'When cyber-insurance counsel or external incident-response partners request raw campaign logs, sharing portal screenshots falls short. They need clean tabular evidence listing every impacted mailbox, delivery time, verdict, and message ID.',
      'Threat Explorer delivers convenient one-click exports, yet careless export sizing or opening unescaped CSVs directly in Excel introduces silent truncation and formula-injection risks.'
    ],
    deepDive: [
      'Threat Explorer caps single CSV downloads (typically 200,000 rows in supported Defender for Office 365 Plan 2 views, or smaller subsets depending on blade filters). Always compare exported line counts against a quick EmailEvents count query in Advanced Hunting to prove completeness.',
      'Like Purview UAL exports, malicious email subjects crafted starting with =, +, -, or @ become active Excel formulas if double-clicked raw! Always sanitize or open CSVs in read-only forensic tools rather than raw Excel editing.'
    ],
    scenario: [
      'Following a multi-day spoofing campaign at contoso-demo.invalid, legal requests a list of all affected recipients. Exporting sliced Threat Explorer CSVs, cross-checking total row count against EmailEvents KQL, and keeping untouched originals hashed delivers defensible evidence while AuditVane handles Purview rule logs locally.'
    ],
    fieldTable: [
      ['NetworkMessageId', 'Immutable message identifier inside CSV export', 'Cross-checks exact parity against KQL EmailEvents'],
      ['Delivery action / location', 'Final mail placement status at export time', 'Proves whether messages reached user Inboxes'],
      ['Original vs. Latest location', 'Shows retroactive ZAP or admin moves', 'Documents remediation timeline cleanly'],
      ['Subjects / Display Names', 'Untrusted external user-controlled strings', 'Risk of Excel formula injection (=, +, -, @)'],
      ['Date/Time UTC', 'Exported delivery timestamp', 'Do not re-save in Excel or UTC format mutates']
    ],
    comparisonTitle: 'Threat Explorer CSV vs. Advanced Hunting KQL Export',
    comparisonHeaders: ['Method', 'Strength', 'Key Caution'],
    comparisonRows: [
      ['Threat Explorer UI Export', 'Fast point-and-click for legal bundles', 'Watch portal export row cap & formula strings'],
      ['Advanced Hunting KQL Export', 'Exact custom joins & column filtering', 'Portal UI caps 10k-100k rows; use API for huge pulls'],
      ['Graph runHuntingQuery Script', 'Automated, repeatable, version-controlled', 'Rate-limit backoff & slice windows cleanly']
    ],
    jsonTitle: 'Representative Export Verification Manifest',
    jsonSample: '{\n  "Campaign": "Demo-Invoice-Phish-2026-12",\n  "KqlEmailEventsCount": 148,\n  "ExplorerCsvRows": 148,\n  "Sha256Original": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",\n  "DateRangeUtc": "2026-12-15T00:00Z to 2026-12-17T23:59Z"\n}',
    jsonWalkthrough: [
      'Matching KqlEmailEventsCount against ExplorerCsvRows proves zero silent portal truncation occurred before handing evidence to legal review.',
      'Recording SHA256 of the untouched export maintains forensic chain of custody.'
    ],
    commandTitle: 'KQL Query: Cross-Check Exact Row Count Before Exporting CSV',
    commandSample: 'EmailEvents\n| where Timestamp between (datetime(2026-12-15T00:00:00Z) .. datetime(2026-12-17T23:59:59Z))\n| where EmailDirection == "Inbound" and SenderIPv4 == "198.51.100.42"\n| summarize TotalRows = count(), UniqueMsgs = dcount(NetworkMessageId), UniqueRecipients = dcount(RecipientEmailAddress)',
    commandOutputTitle: 'Sample KQL Parity Check Output',
    commandOutputSample: 'TotalRows UniqueMsgs UniqueRecipients\n--------- ---------- ----------------\n148       148        139',
    triageSteps: [
      'Run the quick EmailEvents count query first to confirm expected export row count and date boundaries.',
      'Export Threat Explorer CSV using matching UTC bounds and record the original file SHA256 digest.',
      'Preserve the raw untouched CSV separately before opening any working copy; never hit Ctrl+S inside Excel.',
      'Neutralize Excel formula prefixes (=, +, -, @) before distributing spreadsheets to non-technical stakeholders.'
    ],
    verificationChecklist: [
      'Exported CSV row count matches KQL UniqueMsgs / TotalRows accurately.',
      'Original CSV SHA256 hash recorded in incident case notes.',
      'Shared stakeholder spreadsheets have CSV formula risks neutralized cleanly.'
    ],
    pitfalls: [
      'Double-clicking a raw CSV in Excel silently strips leading zeroes, localizes UTC timestamps, and risks evaluating malicious Subject strings starting with = as spreadsheet formulas.',
      'Threat Explorer requires Defender for Office 365 Plan 2 licensing; Plan 1 tenants rely on Real-Time Detections with narrower export and remediation depth.'
    ],
    faqs: [
      { q: 'Why verify Explorer row count with KQL?', a: 'Portal UI exports occasionally truncate silently under large multi-week sweeps or changed filters; KQL gives fast authoritative row parity.' },
      { q: 'How does AuditVane protect exported CSVs?', a: 'AuditVane processes files locally with 0 bytes uploaded and neutralizes leading formula characters automatically when exporting Flattened CSVs.' },
      { q: 'Can Threat Explorer export full email EML bodies?', a: 'Individual authorized analysts can preview/download EMLs selectively inside RBAC limits, though bulk body pulls typically use Purview Content Search.' }
    ],
    relatedSlugs: ['graph-security-hunting-api-automation', 'defender-emailevents-phishing-bec-kql', 'defender-attack-simulation-phish-triage']
  },
  {
    slug: 'defender-attack-simulation-phish-triage',
    layoutVariant: 'walkthrough',
    seoTitle: 'Attack Simulation vs Real Phish Triage',
    title: 'Separating Attack Simulation Training from Real Phishing in KQL',
    description: 'Exclude Microsoft Defender Attack Simulation Training campaigns cleanly without blinding SOC detection rules against real phishing lookalikes.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'Attack Simulation vs real phish KQL',
    mitreId: 'T1566',
    relatedRules: ['AV-001', 'AV-006'],
    readTime: '6 min read',
    published: '2026-12-18',
    updated: '2026-12-19',
    directAnswer: 'Authorized Microsoft Defender Attack Simulation Training emails trigger real-looking clicks, reports, and phishing alerts inside EmailEvents and UrlClickEvents. Avoid excluding broad sender strings or subjects—instead correlate specifically against exact documented simulation metadata (DeliveryAction, known campaign timestamps, or dedicated training tags) so attackers cannot spoof simulation pretexts to evade SOC alerts.',
    intro: [
      'Few things erode SOC morale faster than waking an on-call analyst for a simulated executive phish run by the awareness team without advance ticketing. Worse, hasty permanent exclusions ("ignore any subject containing Password Expiry Test") create glaring bypasses for real attackers.',
      'Proper KQL separation isolates authorized simulation metrics cleanly for training dashboards while keeping full detection rigor active against genuine lookalikes.'
    ],
    deepDive: [
      'Inside EmailEvents and EmailPostDeliveryEvents, Microsoft Attack Simulation Training sends authorized mail via controlled internal/third-party simulation delivery rules—never bypass anti-phish filters with sloppy wildcard subject allowlists. Instead maintain a time-bounded simulation Watchlist or campaign NetworkMessageId window documented ahead of launch.',
      'Compare ThreatTypes and SenderIPv4 strictly when building exclusions: any phishing email arriving outside the scheduled simulation window or from an unexpected IPv4 must still page SOC normally.'
    ],
    scenario: [
      'An awareness manager at contoso-demo.invalid launches a quarterly credential test without updating a broad ignore rule. Using a time-bounded KQL campaign filter matching the exact authorized sender IP and 24-hour window separates training clicks from a genuine real phishing message that arrived from 198.51.100.219 the very same afternoon.'
    ],
    fieldTable: [
      ['DetectionMethods / Tags', 'Indicates known simulation override or delivery rule', 'Verify strictly against approved campaign calendar'],
      ['SenderIPv4 / Return-Path', 'Authorized simulation engine sending infrastructure', 'Spoofed lookalikes show mismatched external IPs'],
      ['Campaign Window (UTC)', 'Exact start and end timestamps of training run', 'Prevents permanent evergreen blind spots'],
      ['UrlClickEvents', 'Tracks clicks for training metrics vs. real risk', 'Separate training metrics cleanly from IR alerts'],
      ['EmailDirection', 'Inbound vs. Intra-org delivery metadata', 'Spot unauthorized internal phishing abuse']
    ],
    comparisonTitle: 'Unsafe vs. Safe Simulation Exclusion Strategies',
    comparisonHeaders: ['Exclusion Approach', 'Risk of Attacker Bypass', 'Recommendation'],
    comparisonRows: [
      ['Ignore Subject containing "Test/Training"', 'Critical (trivial for attackers to copy)', 'Never use'],
      ['Permanent allow on simulation domain', 'High if misconfigured or spoofed', 'Avoid permanent broad allows'],
      ['Time-bounded campaign ID + exact sender IP', 'Very Low (scoped to exact run)', 'Production best practice']
    ],
    jsonTitle: 'Representative Simulation Calendar Control Record',
    jsonSample: '{\n  "CampaignId": "AST-2026-Q4-01",\n  "AuthorizedSenderIP": "192.0.2.240",\n  "StartUtc": "2026-12-18T13:00:00Z",\n  "EndUtc": "2026-12-18T21:00:00Z",\n  "ApprovedBy": "Security-Awareness",\n  "RealAlertsPaused": false\n}',
    jsonWalkthrough: [
      'Keeping RealAlertsPaused false while recording exact StartUtc, EndUtc, and AuthorizedSenderIP lets SOC dashboards tag simulation hits cleanly without turning off real detections.',
      'Comparing unexpected SenderIPv4 198.51.100.219 against the manifest exposes a real concurrent attack immediately.'
    ],
    commandTitle: 'KQL Query: Tagging Authorized Simulation vs. Real Phish Lures',
    commandSample: 'let SimStart = datetime(2026-12-18T13:00:00Z);\nlet SimEnd = datetime(2026-12-18T21:00:00Z);\nlet SimIPs = dynamic(["192.0.2.240"]);\nEmailEvents\n| where Timestamp >= ago(2d) and EmailDirection == "Inbound"\n| where ThreatTypes has "Phish" or DetectionMethods has "impersonation"\n| extend IsAuthorizedSim = (Timestamp between (SimStart .. SimEnd) and SenderIPv4 in (SimIPs))\n| summarize MsgCount = count(), Recipients = dcount(RecipientEmailAddress) by IsAuthorizedSim, SenderFromDomain, SenderIPv4, ThreatTypes\n| order by IsAuthorizedSim asc, MsgCount desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'IsAuthorizedSim SenderFromDomain         SenderIPv4      ThreatTypes MsgCount\n--------------- ------------------------ --------------- ----------- --------\nfalse           login-alert-demo.invalid 198.51.100.219  Phish       12\ntrue            training-demo.invalid    192.0.2.240     Phish       250',
    triageSteps: [
      'Require the awareness team to submit a Simulation Calendar record (exact UTC bounds and sender IPs) before launching campaigns.',
      'Tag matching rows with IsAuthorizedSim = true in reporting rather than deleting or disabling detection rules.',
      'Immediately investigate every IsAuthorizedSim == false phishing cluster—even if it arrives during an active training day.',
      'Keep Entra SigninLogs and AuditVane checks active because attackers routinely exploit busy simulation days for cover.'
    ],
    verificationChecklist: [
      'Zero permanent keyword-based Subject exclusions exist in Sentinel or Defender rules.',
      'Concurrent real phishing arriving outside exact authorized sender IPs triggers full paging.',
      'Third-party training vendor whitelists restrict bypasses strictly to documented simulation ranges.'
    ],
    pitfalls: [
      'Never create broad Exchange Transport Rules bypassing SPF/DKIM/Safe Links globally for a simulation vendor IP without restricting matching simulation headers—preventing tenant abuse.',
      'Always sort IsAuthorizedSim asc so real false-label alerts appear at the top of triage outputs.'
    ],
    faqs: [
      { q: 'Should SOC teams suppress Attack Simulation emails from logs?', a: 'Never delete or drop them from ingestion; simply tag them in dashboards and alerts so awareness metrics and audit trails remain intact.' },
      { q: 'Do real attackers copy "Security Training" themes?', a: 'Yes! Attackers frequently spoof IT test or HR survey pretexts specifically hoping employees or analysts dismiss alerts as harmless drills.' },
      { q: 'Can Attack Simulation run without Sentinel?', a: 'Yes, native Microsoft Defender Attack Simulation Training tracks reports and clicks directly inside the Defender portal and Advanced Hunting.' }
    ],
    relatedSlugs: ['defender-emailevents-phishing-bec-kql', 'defender-threat-explorer-export-guide', 'defender-urlclickevents-safelinks-kql']
  },
  {
    slug: 'kql-join-types-officeactivity-signin',
    layoutVariant: 'reference',
    seoTitle: 'KQL Join Types for M365 Correlation',
    title: 'Choosing the Right KQL Join Type for OfficeActivity and SigninLogs',
    description: 'Master inner, leftouter, leftanti, and leftsemi KQL join kinds to correlate M365 SigninLogs and OfficeActivity accurately without dropping alerts.',
    pillar: 'defender-xdr-kql',
    pillarLabel: 'Defender XDR & Sentinel KQL',
    primaryKeyword: 'KQL join types M365',
    mitreId: 'TA0006',
    relatedRules: ['AV-001', 'AV-006', 'AV-010'],
    readTime: '7 min read',
    published: '2026-12-19',
    updated: '2026-12-20',
    directAnswer: 'In KQL, the default join kind is innerunique—NOT inner—which silently drops matching duplicate rows on the left side and breaks forensic completeness. Always declare kind=inner, kind=leftouter, kind=leftanti, or kind=leftsemi explicitly when correlating OfficeActivity, SigninLogs, and Watchlists so security alerts never lose critical attacker events silently.',
    intro: [
      'The single most common silent bug in Microsoft Sentinel KQL detections is writing a bare join keyword without specifying kind=. KQL defaults to innerunique, deduplicating left-hand matches arbitrarily—meaning if an attacker logged in five times from one compromised IP, four of those sessions vanish without a warning.',
      'Picking the exact explicit join flavor makes cross-table queries accurate, predictable, and dramatically faster across large enterprise workspaces.'
    ],
    deepDive: [
      'Use kind=inner when both tables must match (e.g., EmailUrlInfo joined to Inbox-delivered EmailEvents). Use kind=leftouter when preserving every left-hand alert while enriching optional context (like Watchlist tiers). Use kind=leftanti to hunt gaps (alerted messages lacking ZAP Success), and kind=leftsemi to filter left-hand rows efficiently without pulling extra duplicate columns from the right table.',
      'Always place the SMALLER filtered dataset on the left side of the join operator for best memory performance across Sentinel query nodes, and explicitly normalize join keys (tolower, IP port stripping).'
    ],
    scenario: [
      'An analyst at contoso-demo.invalid hunts OfficeActivity inbox rules joined onto SigninLogs using a bare join. Only 1 of 4 attacker sessions surfaces because innerunique deduplicated the left table. Switching explicitly to kind=inner restores the full 4-event compromise timeline immediately.'
    ],
    fieldTable: [
      ['kind=innerunique (DEFAULT)', 'Arbitrarily deduplicates left-table match keys', 'DANGEROUS for DFIR — silently drops rows'],
      ['kind=inner', 'Returns all matching pairs from both tables', 'Standard correlation (Email + Url, Auth + Office)'],
      ['kind=leftouter', 'Keeps all left rows; enriches matches on right', 'Watchlist enrichment without losing unmatched alerts'],
      ['kind=leftanti', 'Returns left rows with NO match on right', 'Gap hunting (unpurged alerts, first-seen IPs)'],
      ['kind=leftsemi', 'Filters left rows that exist on right (no right cols)', 'Fastest membership filter without row blowup']
    ],
    comparisonTitle: 'KQL Join Kind Quick-Reference Matrix',
    comparisonHeaders: ['Join Kind', 'Unmatched Left Kept', 'Typical M365 Security Use'],
    comparisonRows: [
      ['inner', 'No', 'Correlating delivered emails with clicks'],
      ['leftouter', 'Yes (null right cols)', 'Adding VIP_Users Watchlist tier to alerts'],
      ['leftanti', 'Yes (excludes matches)', 'Finding alerts lacking ZAP purge or new IPs'],
      ['leftsemi', 'No (no right cols added)', 'Filtering OfficeActivity to active risky users']
    ],
    jsonTitle: 'Silent Row-Loss Demonstration (innerunique vs. inner)',
    jsonSample: '{\n  "LeftTableRowsMatchingUser": 4,\n  "DefaultInnerUniqueOutput": 1,\n  "ExplicitInnerOutput": 4,\n  "Impact": "3 compromised sessions silently hidden under default join"\n}',
    jsonWalkthrough: [
      'Always writing kind= explicitly turns silent data loss into deterministic, peer-reviewable detection engineering.',
      'For fast membership filtering where right-side columns are unnecessary, kind=leftsemi avoids duplicating multi-row joins altogether.'
    ],
    commandTitle: 'KQL Query: Using leftsemi & leftanti Safely on M365 Tables',
    commandSample: 'let RiskyUsers = SigninLogs\n| where TimeGenerated >= ago(24h) and ResultType == "0" and RiskLevelDuringSignIn in ("medium", "high")\n| project NormUser = tolower(UserPrincipalName);\nlet KnownCorp = _GetWatchlist("Corp_CIDRs") | project Subnet;\nOfficeActivity\n| where TimeGenerated >= ago(24h) and Operation in ("New-InboxRule", "FileDownloaded")\n| extend NormUser = tolower(UserId), NormIP = replace_regex(ClientIP, @":\\d+$", "")\n| join kind=leftsemi RiskyUsers on NormUser\n| summarize Ops = make_set(Operation, 10), Events = count() by NormUser, NormIP\n| order by Events desc',
    commandOutputTitle: 'Sample KQL Result Preview',
    commandOutputSample: 'NormUser                        NormIP         Events Ops\n------------------------------- -------------- ------ --------------------------------\nfinance.lead@contoso-demo.invalid 203.0.113.88 18     ["New-InboxRule","FileDownloaded"]',
    triageSteps: [
      'Audit existing Sentinel and Defender KQL rules for bare join statements lacking an explicit kind= parameter.',
      'Replace default joins with kind=inner, kind=leftouter, kind=leftanti, or kind=leftsemi based on exact intent.',
      'Place the smaller filtered table on the left side of joins and pre-project only required columns to cut memory use.',
      'Verify expected row counts with small known test slices before promoting rules to production.'
    ],
    verificationChecklist: [
      'Zero production security queries rely on implicit default innerunique joins.',
      'Join keys normalize casing (tolower) and strip IPv4 :port suffixes before matching.',
      'Large multi-table joins filter timestamps sharply prior to calling join.'
    ],
    pitfalls: [
      'Using kind=inner between two many-to-many tables (e.g., 50 logins x 100 downloads) triggers a Cartesian row explosion of 5,000 rows; prefer kind=leftsemi or summarize first.',
      'Always verify join performance inside large workspaces: lookup kind=leftouter performs faster than standard join when the right table holds small Watchlist data (<10 MB).'
    ],
    faqs: [
      { q: 'Why did Microsoft make innerunique the default KQL join?', a: 'Historically for analytics performance, innerunique avoids accidental blowups—yet for security forensics it risks silently discarding repeated attacker events.' },
      { q: 'When should I use lookup instead of join?', a: 'Use lookup kind=leftouter when enriching a large event stream against a small reference table (<10 MB) such as Watchlists; KQL broadcasts the small table efficiently.' },
      { q: 'What is the fastest way to find "never seen before" IPs?', a: 'Use kind=leftanti comparing the last 24 hours (left) against the previous 30-day baseline unique IP set (right).' }
    ],
    relatedSlugs: ['sentinel-officeactivity-cross-join-kql', 'kql-make-set-make-list-actor-pivoting', 'kql-summarize-arg-max-m365-hunting']
  }
];

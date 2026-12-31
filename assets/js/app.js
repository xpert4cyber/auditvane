(function () {
  'use strict';

  let currentAnalysis = null;
  let lastRawInput = null;
  let lastInputLabel = '';
  let lastSha256 = '';
  let activeRuleFilter = '';
  let activePackFilter = 'all';
  let activeTab = 'detections';
  let defangEnabled = false;
  let disabledPacks = new Set();
  let workerInstance = null;
  let workerJobId = 0;
  const pendingJobs = new Map();

  function escapeHtml(str) {
    return String(str === null || str === undefined ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtIoc(val) {
    if (!val) return '';
    return defangEnabled && window.AuditVaneEngine && window.AuditVaneEngine.defang
      ? window.AuditVaneEngine.defang(val)
      : String(val);
  }

  function copyText(text, btn) {
    if (!navigator.clipboard || !navigator.clipboard.writeText) return;
    navigator.clipboard.writeText(text).then(function () {
      if (!btn) return;
      const orig = btn.textContent;
      btn.textContent = 'Copied';
      setTimeout(function () { btn.textContent = orig; }, 1400);
    }).catch(function () {});
  }

  function computeSha256(input) {
    if (!window.crypto || !window.crypto.subtle || typeof TextEncoder === 'undefined') {
      return Promise.resolve('');
    }
    const joined = Array.isArray(input) ? input.join('\n') : String(input || '');
    const bytes = new TextEncoder().encode(joined);
    return window.crypto.subtle.digest('SHA-256', bytes).then(function (buf) {
      return Array.from(new Uint8Array(buf)).map((b) => b.toString(16).padStart(2, '0')).join('');
    }).catch(function () { return ''; });
  }

  function initWorker() {
    if (window.location.protocol === 'file:' || typeof Worker === 'undefined') return null;
    try {
      const w = new Worker('assets/js/worker.js');
      w.onmessage = function (ev) {
        const msg = ev.data || {};
        const cb = pendingJobs.get(msg.id);
        if (!cb) return;
        pendingJobs.delete(msg.id);
        if (msg.ok) cb.resolve(msg.result);
        else cb.reject(new Error(msg.error || 'Parse failed'));
      };
      w.onerror = function () {
        workerInstance = null;
        pendingJobs.forEach(function (cb, id) {
          pendingJobs.delete(id);
          try { cb.resolve(window.AuditVaneEngine.analyzeLogs(cb.rawInput, cb.options)); }
          catch (err) { cb.reject(err); }
        });
      };
      return w;
    } catch (_) {
      return null;
    }
  }

  function runAnalysis(rawInput, options) {
    return new Promise(function (resolve, reject) {
      if (!workerInstance) workerInstance = initWorker();
      if (workerInstance) {
        const id = ++workerJobId;
        pendingJobs.set(id, { resolve: resolve, reject: reject, rawInput: rawInput, options: options });
        try {
          workerInstance.postMessage({ id: id, inputs: rawInput, options: options });
          return;
        } catch (_) {
          pendingJobs.delete(id);
          workerInstance = null;
        }
      }
      try { resolve(window.AuditVaneEngine.analyzeLogs(rawInput, options)); }
      catch (err) { reject(err); }
    });
  }

  function renderTimelineSvg(records) {
    const host = document.getElementById('timeline-chart');
    if (!host) return;
    if (!records || records.length === 0) {
      host.innerHTML = '<div class="empty-chart">Load a log file or preset to render the UTC timeline.</div>';
      return;
    }
    const dated = records.filter((r) => r.epochMs > 0);
    if (dated.length === 0) {
      host.innerHTML = '<div class="empty-chart">Parsed ' + records.length + ' events (timestamps missing).</div>';
      return;
    }

    const minT = dated[0].epochMs;
    const maxT = dated[dated.length - 1].epochMs;
    const buckets = 20;
    const span = Math.max(maxT - minT, 60000);
    const counts = Array.from({ length: buckets }, () => ({ clean: 0, flagged: 0, crit: 0 }));

    dated.forEach(function (r) {
      const idx = Math.min(buckets - 1, Math.floor(((r.epochMs - minT) / span) * buckets));
      if (r.maxSeverity === 'critical') counts[idx].crit++;
      else if (r.detections.length > 0) counts[idx].flagged++;
      else counts[idx].clean++;
    });

    const maxCount = Math.max(1, ...counts.map((c) => c.clean + c.flagged + c.crit));
    const width = 620;
    const height = 152;
    const barW = 21;
    const gap = 8;

    let bars = '';
    for (let i = 0; i < buckets; i++) {
      const c = counts[i];
      const total = c.clean + c.flagged + c.crit;
      const critH = Math.round((c.crit / maxCount) * 102);
      const flagH = Math.round((c.flagged / maxCount) * 102);
      const cleanH = Math.round((c.clean / maxCount) * 102);
      const x = 28 + i * (barW + gap);
      const yCrit = 122 - critH;
      const yFlag = yCrit - flagH;
      const yClean = yFlag - cleanH;

      const tip = total + ' events (' + c.crit + ' crit, ' + c.flagged + ' flagged, ' + c.clean + ' clean)';
      bars += '<g><title>' + escapeHtml(tip) + '</title>';
      if (cleanH > 0) bars += '<rect x="' + x + '" y="' + yClean + '" width="' + barW + '" height="' + cleanH + '" rx="2" fill="#3b82f6" opacity="0.72"/>';
      if (flagH > 0) bars += '<rect x="' + x + '" y="' + yFlag + '" width="' + barW + '" height="' + flagH + '" rx="2" fill="#f59e0b"/>';
      if (critH > 0) bars += '<rect x="' + x + '" y="' + yCrit + '" width="' + barW + '" height="' + critH + '" rx="2" fill="#e5484d"/>';
      if (total === 0) bars += '<rect x="' + x + '" y="120" width="' + barW + '" height="2" fill="var(--border-strong)"/>';
      bars += '</g>';
    }

    const startLabel = new Date(minT).toISOString().slice(0, 16).replace('T', ' ') + 'Z';
    const endLabel = new Date(maxT).toISOString().slice(0, 16).replace('T', ' ') + 'Z';

    host.innerHTML =
      '<svg viewBox="0 0 ' + width + ' ' + height + '" role="img" aria-label="Incident Event Timeline Stacked Bar Chart">' +
      '<line x1="24" y1="20" x2="608" y2="20" stroke="var(--border)" stroke-width="1" stroke-dasharray="2 3"/>' +
      '<line x1="24" y1="71" x2="608" y2="71" stroke="var(--border)" stroke-width="1" stroke-dasharray="2 3"/>' +
      '<line x1="24" y1="122" x2="608" y2="122" stroke="var(--border-strong)" stroke-width="1"/>' +
      '<text x="18" y="24" text-anchor="end" font-family="var(--font-mono)" font-size="9" fill="var(--text-soft)">' + maxCount + '</text>' +
      '<text x="18" y="125" text-anchor="end" font-family="var(--font-mono)" font-size="9" fill="var(--text-soft)">0</text>' +
      bars +
      '<text x="28" y="142" font-family="var(--font-mono)" font-size="9.5" fill="var(--text-soft)">' + escapeHtml(startLabel) + '</text>' +
      '<text x="606" y="142" text-anchor="end" font-family="var(--font-mono)" font-size="9.5" fill="var(--text-soft)">' + escapeHtml(endLabel) + '</text>' +
      '</svg>';
  }

  function renderTacticsAndIps(analysis) {
    const ipHost = document.getElementById('ip-chart');
    if (ipHost) {
      const topIps = (analysis.iocs.ips || []).slice(0, 5);
      if (topIps.length === 0) {
        ipHost.innerHTML = '<div class="empty-chart">No client IP fields in current dataset.</div>';
      } else {
        const maxVal = Math.max(1, topIps[0].count);
        ipHost.innerHTML = '<div class="hbar-list">' + topIps.map(function (item) {
          const pct = Math.max(8, Math.round((item.count / maxVal) * 100));
          return '<div class="hbar-row"><span class="hbar-label mono">' + escapeHtml(fmtIoc(item.value)) + '</span><span class="hbar-track"><span class="hbar-fill" style="width:' + pct + '%"></span></span><span class="hbar-val mono">' + item.count + '</span></div>';
        }).join('') + '</div>';
      }
    }

    const tacticHost = document.getElementById('tactic-chart');
    if (tacticHost) {
      const topTactics = (analysis.tactics || []).slice(0, 5);
      if (topTactics.length === 0) {
        tacticHost.innerHTML = '<div class="empty-chart">No ATT&amp;CK tactics triggered.</div>';
      } else {
        const maxT = Math.max(1, topTactics[0].count);
        tacticHost.innerHTML = '<div class="hbar-list">' + topTactics.map(function (t) {
          const pct = Math.max(8, Math.round((t.count / maxT) * 100));
          return '<div class="hbar-row"><span class="hbar-label">' + escapeHtml(t.name) + '</span><span class="hbar-track"><span class="hbar-fill is-amber" style="width:' + pct + '%"></span></span><span class="hbar-val mono">' + t.count + '</span></div>';
        }).join('') + '</div>';
      }
    }
  }

  function renderMetaStrip(analysis) {
    const schemaHost = document.getElementById('schema-pills');
    if (schemaHost) {
      schemaHost.innerHTML = (analysis.iocs.schemas || []).map(function (sc) {
        return '<span class="meta-chip">' + escapeHtml(sc.value) + ' <strong>' + sc.count + '</strong></span>';
      }).join('');
    }
    const shaEl = document.getElementById('evidence-sha256');
    if (shaEl) {
      shaEl.textContent = lastSha256 ? ('SHA-256: ' + lastSha256.slice(0, 16) + '…') : 'SHA-256: local';
      shaEl.title = lastSha256 || 'SHA-256 digest of loaded evidence';
    }
    const activeRuleCount = window.AuditVaneEngine.DETECTION_RULES.filter((r) => !disabledPacks.has(r.pack)).length;
    const activeEl = document.getElementById('active-rules-count');
    if (activeEl) activeEl.textContent = activeRuleCount + '/' + window.AuditVaneEngine.DETECTION_RULES.length;

    const verdictEl = document.getElementById('exec-verdict-chip');
    if (verdictEl && analysis.executiveBrief) {
      const v = analysis.executiveBrief.verdict || 'LOW / BASELINE';
      verdictEl.textContent = v;
      verdictEl.title = 'Confidence: ' + (analysis.executiveBrief.confidence || 'N/A');
      verdictEl.className = 'meta-chip exec-verdict-chip ' + (
        v.indexOf('CRITICAL') !== -1 ? 'is-critical' :
          (v.indexOf('HIGH') !== -1 ? 'is-high' : (v.indexOf('MODERATE') !== -1 ? 'is-medium' : 'is-low'))
      );
    }

    const detCount = document.getElementById('tab-count-detections');
    const evCount = document.getElementById('tab-count-events');
    const iocCount = document.getElementById('tab-count-iocs');
    const chainCount = document.getElementById('tab-count-chains');
    if (detCount) detCount.textContent = String(analysis.findings.length);
    if (evCount) evCount.textContent = String(analysis.records.length);
    if (iocCount) iocCount.textContent = String(analysis.iocs.ips.length + analysis.iocs.actors.length + analysis.iocs.urls.length);
    if (chainCount) chainCount.textContent = String((analysis.attackChains || []).length + (analysis.sessionPivots || []).length);
    const peakRiskEl = document.getElementById('peak-risk-score');
    if (peakRiskEl) peakRiskEl.textContent = String(analysis.summary.maxRiskScore || 0) + '/100';
  }

  function syncScrollCaps() {
    const cap = window.AuditVaneApplyScrollCap;
    if (!cap) return;
    const findScroll = document.getElementById('findings-container');
    if (findScroll) cap(findScroll.closest('.table-scroll'), '#findings-container tr[data-rule-id]');
    const evScroll = document.getElementById('events-tbody');
    if (evScroll) cap(evScroll.closest('.table-scroll'), '#events-tbody tr[data-rec-idx]');
    const riskScroll = document.getElementById('actor-risk-tbody');
    if (riskScroll) cap(riskScroll.closest('.table-scroll'), '#actor-risk-tbody tr');
    const chainGrid = document.getElementById('attack-chains-grid');
    if (chainGrid) cap(chainGrid, '.intel-card', { mode: 'grid', isTable: false });
    document.querySelectorAll('#ioc-matrix-body .ioc-list').forEach(function (el) {
      cap(el, '.ioc-line', { isTable: false });
    });
    const aadScroll = document.getElementById('lookup-aadsts-tbody');
    if (aadScroll) cap(aadScroll.closest('.table-scroll'), '#lookup-aadsts-tbody tr');
    const rtScroll = document.getElementById('lookup-rt-tbody');
    if (rtScroll) cap(rtScroll.closest('.table-scroll'), '#lookup-rt-tbody tr');
    const drawerTable = document.querySelector('#modal-body .compact-table');
    if (drawerTable) cap(drawerTable.closest('.table-scroll'), 'tbody tr');
  }

  function renderFindings(findings) {
    const container = document.getElementById('findings-container');
    if (!container) return;

    const filtered = (findings || []).filter(function (entry) {
      return activePackFilter === 'all' || entry.rule.pack === activePackFilter;
    });

    if (filtered.length === 0) {
      container.innerHTML = '<tr><td colspan="7" class="empty-cell">No detection rules matched the active filters/rule packs.</td></tr>';
      return;
    }

    container.innerHTML = filtered.map(function (entry) {
      const r = entry.rule;
      const isAct = activeRuleFilter === r.id ? ' class="is-selected"' : '';
      return (
        '<tr' + isAct + ' data-rule-id="' + escapeHtml(r.id) + '" tabindex="0" role="button" aria-label="Filter timeline by ' + escapeHtml(r.id) + '">' +
        '<td class="mono"><strong>' + escapeHtml(r.id) + '</strong></td>' +
        '<td><span class="sev-badge ' + escapeHtml(r.severity) + '">' + escapeHtml(r.severity) + '</span></td>' +
        '<td><strong>' + escapeHtml(r.title) + '</strong><div class="sub-line">' + escapeHtml(r.description) + '</div></td>' +
        '<td class="mono cell-mitre">' + escapeHtml(r.mitre) + '<div class="sub-line">' + escapeHtml(r.tactic) + '</div></td>' +
        '<td><span class="pack-chip">' + escapeHtml(r.pack) + '</span></td>' +
        '<td class="mono"><strong>' + entry.count + '</strong></td>' +
        '<td><a href="guides/' + escapeHtml(r.guide) + '/" class="row-link">Guide &rarr;</a></td>' +
        '</tr>'
      );
    }).join('');

    container.querySelectorAll('tr[data-rule-id]').forEach(function (row) {
      function selectRule(e) {
        if (e && e.target && e.target.closest && e.target.closest('a')) return;
        const rid = row.getAttribute('data-rule-id');
        activeRuleFilter = activeRuleFilter === rid ? '' : rid;
        renderFindings(currentAnalysis.findings);
        renderTable();
        if (activeRuleFilter) switchTab('events');
      }
      row.addEventListener('click', selectRule);
      row.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' || e.key === ' ') {
          if (e.target && e.target.closest && e.target.closest('a')) return;
          e.preventDefault();
          selectRule(e);
        }
      });
    });
    syncScrollCaps();
  }

  function renderPackFilterBar() {
    const bar = document.getElementById('finding-pack-filters');
    if (!bar || !window.AuditVaneEngine) return;
    const packs = [{ id: 'all', label: 'All Packs' }].concat(window.AuditVaneEngine.RULE_PACKS);
    bar.innerHTML = packs.map(function (p) {
      return '<button type="button" class="mini-pill' + (activePackFilter === p.id ? ' is-active' : '') + '" data-pack-filter="' + escapeHtml(p.id) + '">' + escapeHtml(p.label) + '</button>';
    }).join('');
    bar.querySelectorAll('[data-pack-filter]').forEach(function (b) {
      b.addEventListener('click', function () {
        activePackFilter = b.getAttribute('data-pack-filter') || 'all';
        renderPackFilterBar();
        if (currentAnalysis) renderFindings(currentAnalysis.findings);
      });
    });
  }

  function formatRuleRanges(packRules) {
    if (!packRules.length) return '';
    const nums = packRules.map((r) => {
      const m = /^AV-(\d+)$/.exec(r.id);
      return m ? Number(m[1]) : NaN;
    });
    if (nums.some((n) => Number.isNaN(n))) {
      return packRules[0].id + (packRules.length > 1 ? '–' + packRules[packRules.length - 1].id : '');
    }
    nums.sort((a, b) => a - b);
    const fmt = (n) => 'AV-' + String(n).padStart(3, '0');
    const ranges = [];
    let start = nums[0];
    let prev = nums[0];
    for (let i = 1; i <= nums.length; i += 1) {
      if (i < nums.length && nums[i] === prev + 1) {
        prev = nums[i];
        continue;
      }
      ranges.push(start === prev ? fmt(start) : fmt(start) + '–' + fmt(prev));
      if (i < nums.length) { start = nums[i]; prev = nums[i]; }
    }
    return ranges.join(', ');
  }

  function renderRulePacksMatrix() {
    const host = document.getElementById('rule-packs-grid');
    if (!host || !window.AuditVaneEngine) return;
    const rules = window.AuditVaneEngine.DETECTION_RULES;
    const firedByPack = {};
    if (currentAnalysis) {
      currentAnalysis.findings.forEach((f) => {
        firedByPack[f.rule.pack] = (firedByPack[f.rule.pack] || 0) + 1;
      });
    }

    host.innerHTML = window.AuditVaneEngine.RULE_PACKS.map(function (p) {
      const enabled = !disabledPacks.has(p.id);
      const packRules = rules.filter((r) => r.pack === p.id);
      const hits = firedByPack[p.id] || 0;
      return (
        '<label class="pack-card' + (enabled ? '' : ' is-disabled') + '">' +
        '<div class="pack-card-top">' +
        '<input type="checkbox" data-toggle-pack="' + escapeHtml(p.id) + '"' + (enabled ? ' checked' : '') + '>' +
        '<strong>' + escapeHtml(p.label) + '</strong>' +
        '<span class="mono pack-hits">' + hits + ' hit' + (hits === 1 ? '' : 's') + '</span>' +
        '</div>' +
        '<div class="sub-line mono">' + packRules.length + ' rules · ' + escapeHtml(formatRuleRanges(packRules)) + '</div>' +
        '</label>'
      );
    }).join('');

    host.querySelectorAll('input[data-toggle-pack]').forEach(function (chk) {
      chk.addEventListener('change', function () {
        const pid = chk.getAttribute('data-toggle-pack');
        if (chk.checked) disabledPacks.delete(pid);
        else disabledPacks.add(pid);
        if (lastRawInput !== null) {
          reRunCurrent();
        }
      });
    });
  }

  function renderIocs(iocs) {
    const host = document.getElementById('ioc-matrix-body');
    if (!host || !iocs) return;
    const classify = window.AuditVaneEngine && window.AuditVaneEngine.classifyIp;

    const groups = [
      { title: 'Source IP Addresses', items: iocs.ips.slice(0, 30).map((x) => ({ v: fmtIoc(x.value), c: x.count, tag: classify ? classify(x.value) : '' })) },
      { title: 'Actors / UPNs / App IDs', items: iocs.actors.slice(0, 30).map((x) => ({ v: x.value, c: x.count, tag: '' })) },
      { title: 'User-Agents & Clients', items: iocs.userAgents.slice(0, 20).map((x) => ({ v: x.value, c: x.count, tag: '' })) },
      { title: 'Flagged Targets / URLs', items: iocs.suspiciousTargets.concat(iocs.urls).slice(0, 25).map((v) => ({ v: fmtIoc(v), c: 1, tag: '' })) }
    ];

    host.innerHTML = groups.map(function (g) {
      const copyPayload = g.items.map((i) => i.v).join('\n');
      return (
        '<div class="ioc-group-card">' +
        '<div class="ioc-group-head"><strong>' + escapeHtml(g.title) + ' (' + g.items.length + ')</strong>' +
        '<button type="button" class="mini-btn" data-copy-list="' + escapeHtml(copyPayload) + '">Copy</button></div>' +
        '<div class="ioc-list">' + (g.items.length
          ? g.items.map((i) => '<div class="ioc-line"><span class="mono">' + escapeHtml(i.v) + (i.tag ? ' <span class="ip-class-tag">' + escapeHtml(i.tag.replace(' (RFC1918)', '').replace(' (RFC5737)', '')) + '</span>' : '') + '</span><span class="ioc-cnt mono">' + i.c + '</span></div>').join('')
          : '<div class="sub-line">None extracted.</div>') +
        '</div></div>'
      );
    }).join('');

    host.querySelectorAll('button[data-copy-list]').forEach(function (b) {
      b.addEventListener('click', function () {
        copyText(b.getAttribute('data-copy-list') || '', b);
      });
    });
    syncScrollCaps();
  }

  function renderRiskAndChains(analysis) {
    const riskHost = document.getElementById('actor-risk-tbody');
    if (riskHost) {
      const profiles = (analysis && analysis.actorRiskProfiles) || [];
      if (profiles.length === 0) {
        riskHost.innerHTML = '<tr><td colspan="6" class="empty-cell">No actors scored yet.</td></tr>';
      } else {
        riskHost.innerHTML = profiles.slice(0, 30).map(function (p) {
          const barCls = p.tier === 'critical' ? 'is-crit' : (p.tier === 'high' ? 'is-high' : (p.tier === 'medium' ? 'is-med' : ''));
          return (
            '<tr>' +
            '<td class="mono"><strong>' + escapeHtml(p.actor) + '</strong><div class="sub-line">' + escapeHtml(p.schemas.join(', ')) + '</div></td>' +
            '<td><div class="risk-meter-wrap"><span class="mono"><strong>' + p.riskScore + '</strong>/100</span><span class="risk-track"><span class="risk-fill ' + barCls + '" style="width:' + p.riskScore + '%"></span></span></div></td>' +
            '<td><span class="sev-badge ' + escapeHtml(p.tier === 'low' ? 'clean' : p.tier) + '">' + escapeHtml(p.tier) + '</span></td>' +
            '<td class="mono">' + p.rulesFired.length + ' (' + p.flaggedCount + ' ev)</td>' +
            '<td>' + (p.stages.length ? '<div class="chain-stages">' + p.stages.map((s) => '<span class="stage-chip">' + escapeHtml(s) + '</span>').join('<span class="stage-arr">&rarr;</span>') + '</div>' : '<span class="sub-line">No attack stages</span>') + '</td>' +
            '<td class="mono">' + p.ipCount + ' IP · ' + p.countryCount + ' geo · ' + p.durationMinutes + 'm</td>' +
            '</tr>'
          );
        }).join('');
      }
    }

    const chainHost = document.getElementById('attack-chains-grid');
    if (chainHost) {
      const chains = (analysis && analysis.attackChains) || [];
      const pivots = (analysis && analysis.sessionPivots) || [];
      const cov = (analysis && analysis.mitreCoverage) || [];

      const chainCards = chains.map(function (c) {
        return (
          '<div class="intel-card sev-left-' + escapeHtml(c.tier) + '">' +
          '<div class="intel-card-head"><strong class="mono">' + escapeHtml(c.actor) + '</strong><span class="sev-badge ' + escapeHtml(c.tier) + '">Risk ' + c.riskScore + '/100</span></div>' +
          '<div class="chain-stages">' + c.stages.map((s) => '<span class="stage-chip">' + escapeHtml(s) + '</span>').join('<span class="stage-arr">&rarr;</span>') + '</div>' +
          '<div class="sub-line">' + escapeHtml(c.schemas.join(' + ')) + ' · ' + c.durationMinutes + ' min span' + (c.chainRules.length ? (' · Rules: ' + escapeHtml(c.chainRules.join(', '))) : '') + '</div>' +
          '</div>'
        );
      });

      const pivotCards = pivots.slice(0, 8).map(function (s) {
        return (
          '<div class="intel-card ' + (s.suspiciousFlip ? 'sev-left-critical' : 'sev-left-medium') + '">' +
          '<div class="intel-card-head"><strong class="mono">Session: ' + escapeHtml(s.sessionId) + '</strong><span class="sev-badge ' + (s.suspiciousFlip ? 'critical' : 'medium') + '">' + (s.suspiciousFlip ? 'IP/OS Flip' : 'Multi-Hit') + '</span></div>' +
          '<div class="sub-line"><strong>IPs:</strong> ' + escapeHtml(s.ips.map(fmtIoc).join(', ') || 'N/A') + ' · <strong>OS:</strong> ' + escapeHtml(s.oses.join(' → ') || 'N/A') + '</div>' +
          '<div class="sub-line">' + s.eventCount + ' events (' + s.flaggedCount + ' flagged) · Actors: ' + escapeHtml(s.actors.join(', ')) + '</div>' +
          '</div>'
        );
      });

      const mitreHtml = cov.length
        ? '<div class="intel-card" style="grid-column:1 / -1;"><div class="intel-card-head"><strong>MITRE ATT&amp;CK Techniques Triggered (' + cov.reduce((acc, x) => acc + x.techniques.length, 0) + ')</strong></div><div class="mitre-cov-list">' + cov.map((x) => '<div class="mitre-cov-item"><span class="stage-chip">' + escapeHtml(x.tactic) + '</span> <span class="mono">' + escapeHtml(x.techniques.join(', ')) + '</span></div>').join('') + '</div></div>'
        : '';

      chainHost.innerHTML = (chainCards.concat(pivotCards).join('') || '<div class="empty-cell">No multi-stage attack chains or session flips detected in this dataset.</div>') + mitreHtml;
    }
    syncScrollCaps();
  }

  function renderLookupTables(filterText) {
    const q = String(filterText || '').trim().toLowerCase();
    const aadHost = document.getElementById('lookup-aadsts-tbody');
    const rtHost = document.getElementById('lookup-rt-tbody');
    if (!window.AuditVaneEngine) return;

    if (aadHost) {
      const entries = Object.entries(window.AuditVaneEngine.ENTRA_ERROR_CODES)
        .filter(([code, desc]) => !q || code.toLowerCase().indexOf(q) !== -1 || desc.toLowerCase().indexOf(q) !== -1 || ('aadsts' + code).indexOf(q) !== -1);
      aadHost.innerHTML = entries.length
        ? entries.map(([code, desc]) => '<tr><td class="mono"><strong>AADSTS' + escapeHtml(code) + '</strong></td><td>' + escapeHtml(desc) + '</td></tr>').join('')
        : '<tr><td colspan="2" class="empty-cell">No matching AADSTS codes.</td></tr>';
    }
    if (rtHost) {
      const entries = Object.entries(window.AuditVaneEngine.RECORD_TYPES)
        .filter(([id, name]) => !q || id.indexOf(q) !== -1 || name.toLowerCase().indexOf(q) !== -1);
      rtHost.innerHTML = entries.length
        ? entries.map(([id, name]) => '<tr><td class="mono"><strong>' + escapeHtml(id) + '</strong></td><td class="mono">' + escapeHtml(name) + '</td></tr>').join('')
        : '<tr><td colspan="2" class="empty-cell">No matching RecordTypes.</td></tr>';
    }
    syncScrollCaps();
  }

  function openInspectorDrawer(record) {
    const backdrop = document.getElementById('inspector-modal');
    const titleEl = document.getElementById('modal-title');
    const bodyEl = document.getElementById('modal-body');
    if (!backdrop || !bodyEl) return;

    if (titleEl) titleEl.textContent = record.operation + ' · ' + (record.timestamp || ('Event #' + (record.index + 1)));

    const ruleCards = record.detections.map(function (rid) {
      const f = currentAnalysis && currentAnalysis.findings.find((x) => x.rule.id === rid);
      if (!f) return '';
      const r = f.rule;
      return (
        '<div class="drawer-rule sev-left-' + escapeHtml(r.severity) + '">' +
        '<div class="drawer-rule-head"><span class="mono"><strong>' + escapeHtml(r.id) + '</strong> · ' + escapeHtml(r.mitre) + '</span><span class="sev-badge ' + escapeHtml(r.severity) + '">' + escapeHtml(r.severity) + '</span></div>' +
        '<div><strong>' + escapeHtml(r.title) + '</strong></div>' +
        '<p>' + escapeHtml(r.description) + '</p>' +
        '<div class="sub-line"><strong>FP Note:</strong> ' + escapeHtml(r.fpNote) + '</div>' +
        '<div class="sub-line" style="margin-top:4px;"><strong>Remediation:</strong> ' + escapeHtml(r.remediation) + '</div>' +
        '<pre class="drawer-kql"><code>' + escapeHtml(r.kql) + '</code></pre>' +
        '<div class="drawer-rule-actions"><button type="button" class="mini-btn" data-copy-kql="' + escapeHtml(r.kql) + '">Copy KQL</button><a class="mini-btn" href="guides/' + escapeHtml(r.guide) + '/">Open Guide &rarr;</a></div>' +
        '</div>'
      );
    }).join('');

    const flatRows = Object.keys(record.flat).sort().map(function (k) {
      return '<tr><td class="mono" style="width:38%;"><strong>' + escapeHtml(k) + '</strong></td><td class="mono">' + escapeHtml(record.flat[k]) + '</td></tr>';
    }).join('');

    bodyEl.innerHTML =
      '<div class="drawer-meta-grid">' +
      '<div><span>Schema</span><strong class="mono">' + escapeHtml(record.sourceType) + '</strong></div>' +
      '<div><span>Actor</span><strong class="mono">' + escapeHtml(record.actor) + '</strong></div>' +
      '<div><span>Client IP</span><strong class="mono">' + escapeHtml(fmtIoc(record.clientIp || 'N/A')) + '</strong></div>' +
      '<div><span>Location</span><strong>' + escapeHtml(record.location || 'N/A') + '</strong></div>' +
      '</div>' +
      (ruleCards ? '<h4 class="drawer-h4">Matched Detection Rules (' + record.detections.length + ')</h4>' + ruleCards : '') +
      '<h4 class="drawer-h4">Flattened Fields (' + Object.keys(record.flat).length + ' Keys)</h4>' +
      '<div class="table-scroll"><table class="doc-table compact-table"><thead><tr><th scope="col">Key</th><th scope="col">Value</th></tr></thead><tbody>' + flatRows + '</tbody></table></div>' +
      '<div style="display:flex;justify-content:space-between;align-items:center;"><h4 class="drawer-h4" style="margin:14px 0 8px;">Raw Event JSON</h4><button type="button" class="mini-btn" id="btn-copy-raw-json">Copy JSON</button></div>' +
      '<pre class="drawer-json"><code>' + escapeHtml(JSON.stringify(record.raw, null, 2)) + '</code></pre>';

    bodyEl.querySelectorAll('button[data-copy-kql]').forEach(function (b) {
      b.addEventListener('click', function () { copyText(b.getAttribute('data-copy-kql') || '', b); });
    });
    const rawBtn = document.getElementById('btn-copy-raw-json');
    if (rawBtn) {
      rawBtn.addEventListener('click', function () { copyText(JSON.stringify(record.raw, null, 2), rawBtn); });
    }

    backdrop.classList.add('is-open');
    syncScrollCaps();
  }

  function renderTable() {
    const tbody = document.getElementById('events-tbody');
    const countLabel = document.getElementById('table-filter-count');
    if (!tbody || !currentAnalysis) return;

    const searchInput = document.getElementById('filter-search');
    const sevSelect = document.getElementById('filter-severity');
    const sourceSelect = document.getElementById('filter-source');

    const q = searchInput ? searchInput.value.trim().toLowerCase() : '';
    const sev = sevSelect ? sevSelect.value : 'all';
    const src = sourceSelect ? sourceSelect.value : 'all';

    const filtered = currentAnalysis.records.filter(function (r) {
      if (activeRuleFilter && r.detections.indexOf(activeRuleFilter) === -1) return false;
      if (sev === 'flagged' && r.detections.length === 0) return false;
      if (sev === 'critical' && r.maxSeverity !== 'critical') return false;
      if (sev === 'high' && r.maxSeverity !== 'high' && r.maxSeverity !== 'critical') return false;
      if (sev === 'medium' && ['critical', 'high', 'medium'].indexOf(r.maxSeverity) === -1) return false;
      if (src !== 'all' && r.sourceType !== src) return false;
      if (q && r.searchBlob.indexOf(q) === -1 && r.actor.toLowerCase().indexOf(q) === -1 && r.operation.toLowerCase().indexOf(q) === -1) return false;
      return true;
    });

    if (countLabel) {
      countLabel.textContent = 'Showing ' + filtered.length + ' of ' + currentAnalysis.records.length + ' events' + (activeRuleFilter ? ' · Filtered by ' + activeRuleFilter : '');
    }
    const clearFilterBtn = document.getElementById('btn-clear-rule-filter');
    if (clearFilterBtn) clearFilterBtn.hidden = !activeRuleFilter;

    const slice = filtered.slice(0, 500);
    tbody.innerHTML = slice.map(function (r) {
      return (
        '<tr data-rec-idx="' + r.index + '" class="sev-row-' + escapeHtml(r.maxSeverity) + '">' +
        '<td class="mono cell-nowrap">' + escapeHtml((r.timestamp || '-').replace('T', ' ')) + '</td>' +
        '<td><span class="sev-badge ' + escapeHtml(r.maxSeverity) + '">' + escapeHtml(r.maxSeverity) + '</span></td>' +
        '<td class="mono cell-rules">' + escapeHtml(r.detections.length ? r.detections.join(', ') : '-') + '</td>' +
        '<td><span class="schema-tag">' + escapeHtml(r.sourceType) + '</span></td>' +
        '<td class="cell-op"><strong>' + escapeHtml(r.operation) + '</strong></td>' +
        '<td class="mono cell-actor">' + escapeHtml(r.actor) + '</td>' +
        '<td class="mono cell-ip"><span class="cell-nowrap">' + escapeHtml(fmtIoc(r.clientIp || '-')) + '</span>' + (r.location ? '<div class="sub-line">' + escapeHtml(r.location) + '</div>' : '') + '</td>' +
        '<td class="mono">' + escapeHtml(fmtIoc((r.target || r.status || '-').slice(0, 88))) + '</td>' +
        '</tr>'
      );
    }).join('');

    if (filtered.length === 0) {
      tbody.innerHTML = '<tr><td colspan="8" class="empty-cell">No matching events for current filters.</td></tr>';
    }

    tbody.querySelectorAll('tr[data-rec-idx]').forEach(function (rowEl) {
      rowEl.addEventListener('click', function () {
        const idx = Number(rowEl.getAttribute('data-rec-idx'));
        const rec = currentAnalysis.records[idx];
        if (rec) openInspectorDrawer(rec);
      });
    });
    syncScrollCaps();
  }

  function updateSummary(summary) {
    const set = function (id, val) {
      const el = document.getElementById(id);
      if (el) el.textContent = String(val);
    };
    set('kpi-total', summary.totalEvents);
    set('kpi-keys', summary.flattenedKeys);
    set('kpi-actors', summary.uniqueActors);
    set('kpi-ips', summary.uniqueIps);
    set('kpi-critical', summary.criticalEvents);
    set('kpi-rules', summary.rulesTriggered + '/' + summary.totalRuleCatalog);
  }

  function switchTab(tabId) {
    activeTab = tabId;
    document.querySelectorAll('.wb-tab').forEach(function (t) {
      const match = t.getAttribute('data-wb-tab') === tabId;
      t.classList.toggle('is-active', match);
      t.setAttribute('aria-selected', match ? 'true' : 'false');
    });
    document.querySelectorAll('.wb-pane').forEach(function (p) {
      p.hidden = p.getAttribute('data-wb-pane') !== tabId;
    });
    syncScrollCaps();
  }

  function renderAll(analysis) {
    currentAnalysis = analysis;
    updateSummary(analysis.summary);
    renderMetaStrip(analysis);
    renderTimelineSvg(analysis.records);
    renderTacticsAndIps(analysis);
    renderPackFilterBar();
    renderFindings(analysis.findings);
    renderRiskAndChains(analysis);
    renderIocs(analysis.iocs);
    renderRulePacksMatrix();
    renderTable();
  }

  function reRunCurrent() {
    if (lastRawInput === null) return;
    runAnalysis(lastRawInput, { disabledPacks: Array.from(disabledPacks) }).then(function (analysis) {
      renderAll(analysis);
      const statusBanner = document.getElementById('parse-status');
      if (statusBanner) {
        statusBanner.textContent = 'Parsed ' + analysis.summary.totalEvents + ' events · ' + analysis.summary.flattenedKeys + ' keys · ' + analysis.summary.rulesTriggered + '/' + analysis.summary.totalRuleCatalog + ' rules fired (0 bytes uploaded)';
      }
    });
  }

  function loadAndAnalyze(text, label) {
    lastRawInput = text;
    lastInputLabel = label || 'pasted logs';
    activeRuleFilter = '';
    const statusBanner = document.getElementById('parse-status');
    if (statusBanner) statusBanner.textContent = 'Parsing locally (' + lastInputLabel + ')...';

    Promise.all([
      runAnalysis(text, { disabledPacks: Array.from(disabledPacks) }),
      computeSha256(text)
    ]).then(function (res) {
      const analysis = res[0];
      lastSha256 = res[1] || '';
      renderAll(analysis);
      if (statusBanner) {
        statusBanner.textContent = 'Parsed ' + analysis.summary.totalEvents + ' events · ' + analysis.summary.flattenedKeys + ' flattened keys · ' + analysis.summary.rulesTriggered + '/' + analysis.summary.totalRuleCatalog + ' rules fired (0 bytes uploaded)';
      }
      const resultsArea = document.getElementById('workbench-results');
      if (resultsArea) resultsArea.hidden = false;
      syncScrollCaps();
    }).catch(function (err) {
      if (statusBanner) statusBanner.textContent = 'Parse error: ' + (err && err.message ? err.message : 'Invalid format');
    });
  }

  function downloadBlob(filename, mime, content) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1500);
  }

  document.addEventListener('DOMContentLoaded', function () {
    const dropzone = document.getElementById('log-dropzone');
    const fileInput = document.getElementById('log-file-input');
    const pasteBox = document.getElementById('paste-log-input');
    const parsePasteBtn = document.getElementById('btn-parse-paste');
    const clearBtn = document.getElementById('btn-clear-workbench');
    if (!dropzone) return;

    const selectFilesBtn = document.getElementById('btn-select-files');
    let pickerOpening = false;

    function openFilePickerSafe() {
      if (!fileInput || pickerOpening) return;
      pickerOpening = true;
      setTimeout(() => { pickerOpening = false; }, 350);
      fileInput.click();
    }

    function handleFiles(fileList) {
      const files = Array.from(fileList || []);
      if (files.length === 0) return;
      const statusBanner = document.getElementById('parse-status');
      if (statusBanner) statusBanner.textContent = 'Reading ' + files.length + ' local file(s)...';
      Promise.all(files.map((f) => f.text())).then(function (contents) {
        loadAndAnalyze(contents, files.map((f) => f.name).join(', '));
      }).catch(function () {
        if (statusBanner) statusBanner.textContent = 'Could not read selected file(s) from disk.';
      });
    }

    if (selectFilesBtn) {
      selectFilesBtn.addEventListener('click', (e) => e.stopPropagation());
    }
    dropzone.addEventListener('click', function (e) {
      if (e.target === fileInput || (e.target && e.target.closest && e.target.closest('label[for="log-file-input"]'))) return;
      openFilePickerSafe();
    });
    dropzone.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        openFilePickerSafe();
      }
    });
    dropzone.addEventListener('dragover', (e) => { e.preventDefault(); dropzone.classList.add('is-dragover'); });
    dropzone.addEventListener('dragleave', () => dropzone.classList.remove('is-dragover'));
    dropzone.addEventListener('drop', function (e) {
      e.preventDefault();
      dropzone.classList.remove('is-dragover');
      if (e.dataTransfer && e.dataTransfer.files) handleFiles(e.dataTransfer.files);
    });
    if (fileInput) {
      fileInput.addEventListener('change', function () {
        const selected = fileInput.files ? Array.from(fileInput.files) : [];
        fileInput.value = '';
        handleFiles(selected);
      });
    }

    if (parsePasteBtn && pasteBox) {
      parsePasteBtn.addEventListener('click', function () {
        if (!pasteBox.value.trim()) return;
        loadAndAnalyze(pasteBox.value, 'Pasted Snippet');
      });
    }

    if (clearBtn) {
      clearBtn.addEventListener('click', function () {
        if (pasteBox) pasteBox.value = '';
        currentAnalysis = null;
        lastRawInput = null;
        lastSha256 = '';
        activeRuleFilter = '';
        const resultsArea = document.getElementById('workbench-results');
        if (resultsArea) resultsArea.hidden = true;
        const statusBanner = document.getElementById('parse-status');
        if (statusBanner) statusBanner.textContent = 'Workspace cleared. Local memory ready.';
      });
    }

    document.querySelectorAll('.wb-tab').forEach(function (t) {
      t.addEventListener('click', () => switchTab(t.getAttribute('data-wb-tab')));
    });

    const defangChk = document.getElementById('toggle-defang');
    if (defangChk) {
      defangChk.addEventListener('change', function () {
        defangEnabled = defangChk.checked;
        if (currentAnalysis) {
          renderTacticsAndIps(currentAnalysis);
          renderRiskAndChains(currentAnalysis);
          renderIocs(currentAnalysis.iocs);
          renderTable();
        }
      });
    }

    const clearRuleBtn = document.getElementById('btn-clear-rule-filter');
    if (clearRuleBtn) {
      clearRuleBtn.addEventListener('click', function () {
        activeRuleFilter = '';
        if (currentAnalysis) {
          renderFindings(currentAnalysis.findings);
          renderTable();
        }
      });
    }

    function setActiveSampleButton(key) {
      document.querySelectorAll('.sample-bar [data-sample-key]').forEach(function (b) {
        const active = b.getAttribute('data-sample-key') === key;
        b.classList.toggle('is-active', active);
        b.setAttribute('aria-pressed', active ? 'true' : 'false');
      });
    }

    document.querySelectorAll('[data-sample-key]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        const key = btn.getAttribute('data-sample-key');
        const sample = window.AuditVaneSamples && window.AuditVaneSamples[key];
        if (!sample) return;
        if (pasteBox) pasteBox.value = sample.content;
        setActiveSampleButton(key);
        loadAndAnalyze(sample.content, sample.label);
      });
    });

    ['filter-search', 'filter-severity', 'filter-source'].forEach(function (id) {
      const el = document.getElementById(id);
      if (el) el.addEventListener('input', renderTable);
      if (el && el.tagName === 'SELECT') el.addEventListener('change', renderTable);
    });

    const expCsv = document.getElementById('btn-export-csv');
    const expJson = document.getElementById('btn-export-json');
    const expKql = document.getElementById('btn-export-kql');
    const expSplunk = document.getElementById('btn-export-splunk');
    const expSigma = document.getElementById('btn-export-sigma');
    const expStix = document.getElementById('btn-export-stix');
    const expMd = document.getElementById('btn-export-md');
    const expHtml = document.getElementById('btn-export-html');

    if (expCsv) expCsv.addEventListener('click', () => currentAnalysis && downloadBlob('auditvane-flattened.csv', 'text/csv;charset=utf-8', window.AuditVaneEngine.toFlattenedCsv(currentAnalysis.records, { defang: defangEnabled })));
    if (expJson) expJson.addEventListener('click', () => currentAnalysis && downloadBlob('auditvane-case-bundle.json', 'application/json', window.AuditVaneEngine.toJsonCaseBundle(currentAnalysis, { sha256: lastSha256, defang: defangEnabled })));
    if (expKql) expKql.addEventListener('click', () => currentAnalysis && downloadBlob('auditvane-hunt-pack.kql', 'text/plain;charset=utf-8', window.AuditVaneEngine.toKqlPack(currentAnalysis)));
    if (expSplunk) expSplunk.addEventListener('click', () => currentAnalysis && downloadBlob('auditvane-hunt-pack.spl', 'text/plain;charset=utf-8', window.AuditVaneEngine.toSplunkPack(currentAnalysis)));
    if (expSigma) expSigma.addEventListener('click', () => currentAnalysis && downloadBlob('auditvane-sigma-rules.yml', 'application/x-yaml;charset=utf-8', window.AuditVaneEngine.toSigmaYaml(currentAnalysis)));
    if (expStix) expStix.addEventListener('click', () => currentAnalysis && downloadBlob('auditvane-case.stix.json', 'application/json', window.AuditVaneEngine.toStixBundle(currentAnalysis, { sha256: lastSha256 })));
    if (expMd) expMd.addEventListener('click', () => currentAnalysis && downloadBlob('auditvane-incident-report.md', 'text/markdown;charset=utf-8', window.AuditVaneEngine.toMarkdownReport(currentAnalysis, { sha256: lastSha256, defang: defangEnabled })));
    if (expHtml) expHtml.addEventListener('click', () => currentAnalysis && downloadBlob('auditvane-incident-report.html', 'text/html;charset=utf-8', window.AuditVaneEngine.toHtmlReport(currentAnalysis, { sha256: lastSha256, defang: defangEnabled })));

    const lookupSearch = document.getElementById('lookup-search');
    if (lookupSearch) {
      lookupSearch.addEventListener('input', () => renderLookupTables(lookupSearch.value));
    }
    renderLookupTables('');

    const modal = document.getElementById('inspector-modal');
    const closeBtn = document.getElementById('modal-close-btn');
    if (closeBtn && modal) {
      closeBtn.addEventListener('click', () => modal.classList.remove('is-open'));
      modal.addEventListener('click', (e) => { if (e.target === modal) modal.classList.remove('is-open'); });
      document.addEventListener('keydown', (e) => { if (e.key === 'Escape') modal.classList.remove('is-open'); });
    }

    if (window.AuditVaneSamples && window.AuditVaneSamples.bec) {
      setActiveSampleButton('bec');
      loadAndAnalyze(window.AuditVaneSamples.bec.content, window.AuditVaneSamples.bec.label);
    }

    function applyHashTab(overrideHash) {
      const hash = typeof overrideHash === 'string' ? overrideHash : (window.location.hash || '');
      const m = /^#tab-(detections|chains|events|iocs|packs|lookups)$/.exec(hash);
      if (m) {
        const tabId = m[1];
        switchTab(tabId);
        const tabsEl = document.querySelector('.wb-tabs');
        const target = tabId === 'iocs'
          ? (document.getElementById('workbench-results') || tabsEl)
          : (tabsEl || document.getElementById('workbench-results'));
        if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
        return true;
      }
      if (hash === '#workbench') {
        const wb = document.getElementById('workbench');
        if (wb) wb.scrollIntoView({ behavior: 'smooth', block: 'start' });
        return true;
      }
      return false;
    }
    applyHashTab();
    window.addEventListener('hashchange', function () { applyHashTab(); });
    document.querySelectorAll('a[href*="#tab-"], a[href="./#workbench"], a[href="#workbench"]').forEach(function (link) {
      link.addEventListener('click', function (e) {
        const href = link.getAttribute('href') || '';
        const hIdx = href.indexOf('#');
        if (hIdx === -1) return;
        const hash = href.slice(hIdx);
        if (hash === '#workbench' || /^#tab-(detections|chains|events|iocs|packs|lookups)$/.test(hash)) {
          e.preventDefault();
          try {
            if (window.location.hash !== hash) history.pushState(null, '', hash);
          } catch (_) {}
          applyHashTab(hash);
        }
      });
    });
    window.addEventListener('resize', syncScrollCaps, { passive: true });
  });
})();

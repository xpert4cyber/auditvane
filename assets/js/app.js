(function () {
  'use strict';

  let currentAnalysis = null;
  let activeRuleFilter = '';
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

  function initWorker() {
    if (window.location.protocol === 'file:' || typeof Worker === 'undefined') {
      return null;
    }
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
          try {
            cb.resolve(window.AuditVaneEngine.analyzeLogs(cb.rawInput));
          } catch (err) {
            cb.reject(err);
          }
        });
      };
      return w;
    } catch (_) {
      return null;
    }
  }

  function runAnalysis(rawInput) {
    return new Promise(function (resolve, reject) {
      if (!workerInstance) workerInstance = initWorker();
      if (workerInstance) {
        const id = ++workerJobId;
        pendingJobs.set(id, { resolve: resolve, reject: reject, rawInput: rawInput });
        try {
          workerInstance.postMessage({ id: id, inputs: rawInput });
          return;
        } catch (_) {
          pendingJobs.delete(id);
          workerInstance = null;
        }
      }
      try {
        resolve(window.AuditVaneEngine.analyzeLogs(rawInput));
      } catch (err) {
        reject(err);
      }
    });
  }

  function renderTimelineSvg(records) {
    const host = document.getElementById('timeline-chart');
    if (!host) return;
    if (!records || records.length === 0) {
      host.innerHTML = '<p style="color:var(--text-soft);font-size:0.88rem;">Load a log file or sample scenario to render the timeline.</p>';
      return;
    }

    const dated = records.filter((r) => r.epochMs > 0);
    if (dated.length === 0) {
      host.innerHTML = '<p style="color:var(--text-soft);font-size:0.88rem;">Parsed ' + records.length + ' events (timestamps missing for time-bucket chart).</p>';
      return;
    }

    const minT = dated[0].epochMs;
    const maxT = dated[dated.length - 1].epochMs;
    const buckets = 16;
    const span = Math.max(maxT - minT, 60000);
    const counts = Array.from({ length: buckets }, () => ({ clean: 0, flagged: 0 }));

    dated.forEach(function (r) {
      const idx = Math.min(buckets - 1, Math.floor(((r.epochMs - minT) / span) * buckets));
      if (r.detections.length > 0) counts[idx].flagged++;
      else counts[idx].clean++;
    });

    const maxCount = Math.max(1, ...counts.map((c) => c.clean + c.flagged));
    const width = 560;
    const height = 150;
    const barW = 24;
    const gap = 10;

    let bars = '';
    for (let i = 0; i < buckets; i++) {
      const total = counts[i].clean + counts[i].flagged;
      const totalH = Math.round((total / maxCount) * 105);
      const flaggedH = Math.round((counts[i].flagged / maxCount) * 105);
      const cleanH = Math.max(0, totalH - flaggedH);
      const x = 16 + i * (barW + gap);
      const yFlagged = 122 - flaggedH;
      const yClean = yFlagged - cleanH;

      if (cleanH > 0) {
        bars += '<rect x="' + x + '" y="' + yClean + '" width="' + barW + '" height="' + cleanH + '" rx="3" fill="#0284c7" opacity="0.8"/>';
      }
      if (flaggedH > 0) {
        bars += '<rect x="' + x + '" y="' + yFlagged + '" width="' + barW + '" height="' + flaggedH + '" rx="3" fill="#dc2626"/>';
      }
      if (total === 0) {
        bars += '<rect x="' + x + '" y="119" width="' + barW + '" height="3" rx="1.5" fill="var(--border-strong)"/>';
      }
    }

    const startLabel = new Date(minT).toISOString().slice(0, 16).replace('T', ' ') + 'Z';
    const endLabel = new Date(maxT).toISOString().slice(0, 16).replace('T', ' ') + 'Z';

    host.innerHTML =
      '<svg viewBox="0 0 ' + width + ' ' + height + '" role="img" aria-label="Incident Event Timeline Bar Chart">' +
      '<line x1="12" y1="122" x2="552" y2="122" stroke="var(--border-strong)" stroke-width="1"/>' +
      bars +
      '<text x="16" y="142" font-family="ui-monospace, monospace" font-size="10" fill="var(--text-soft)">' + escapeHtml(startLabel) + '</text>' +
      '<text x="546" y="142" text-anchor="end" font-family="ui-monospace, monospace" font-size="10" fill="var(--text-soft)">' + escapeHtml(endLabel) + '</text>' +
      '</svg>';
  }

  function renderIpBreakdownSvg(iocs) {
    const host = document.getElementById('ip-chart');
    if (!host) return;
    const topIps = (iocs && iocs.ips ? iocs.ips : []).slice(0, 5);
    if (topIps.length === 0) {
      host.innerHTML = '<p style="color:var(--text-soft);font-size:0.88rem;">No external client IP fields detected in current dataset.</p>';
      return;
    }

    const maxVal = Math.max(1, topIps[0].count);
    let rows = '';
    topIps.forEach(function (item, idx) {
      const y = 14 + idx * 28;
      const barW = Math.max(14, Math.round((item.count / maxVal) * 210));
      rows +=
        '<text x="6" y="' + (y + 13) + '" font-family="ui-monospace, monospace" font-size="11" fill="var(--text)">' + escapeHtml(item.value) + '</text>' +
        '<rect x="175" y="' + y + '" width="' + barW + '" height="16" rx="4" fill="#0f766e" opacity="0.85"/>' +
        '<text x="' + (182 + barW) + '" y="' + (y + 12) + '" font-family="ui-monospace, monospace" font-size="11" font-weight="700" fill="var(--text-muted)">' + item.count + '</text>';
    });

    host.innerHTML = '<svg viewBox="0 0 430 155" role="img" aria-label="Top Source IPs">' + rows + '</svg>';
  }

  function renderFindings(findings) {
    const container = document.getElementById('findings-container');
    if (!container) return;

    if (!findings || findings.length === 0) {
      container.innerHTML = '<div class="finding-card" style="border-left-color:var(--clean)"><div class="finding-head"><strong>No High-Risk Signatures Triggered</strong><span class="sev-badge clean">Clean</span></div><p class="finding-meta">Loaded events did not match built-in BEC, AiTM, or mass-exfiltration heuristics. Review the flattened event explorer below for manual verification.</p></div>';
      return;
    }

    container.innerHTML = findings.map(function (entry) {
      const r = entry.rule;
      const activeBorder = activeRuleFilter === r.id ? 'outline: 2px solid var(--primary);' : '';
      return (
        '<article class="finding-card sev-' + escapeHtml(r.severity) + '" data-rule-id="' + escapeHtml(r.id) + '" style="' + activeBorder + '" tabindex="0" role="button" aria-label="Filter events by ' + escapeHtml(r.id) + '">' +
        '<div class="finding-head">' +
        '<span style="font-family:var(--font-mono);font-size:0.78rem;font-weight:700;">' + escapeHtml(r.id) + ' · ' + entry.count + ' hit' + (entry.count === 1 ? '' : 's') + '</span>' +
        '<span class="sev-badge ' + escapeHtml(r.severity) + '">' + escapeHtml(r.severity) + '</span>' +
        '</div>' +
        '<h4 class="finding-title">' + escapeHtml(r.title) + '</h4>' +
        '<div class="finding-meta"><div><strong>MITRE:</strong> ' + escapeHtml(r.mitre) + '</div><div style="margin-top:4px;">' + escapeHtml(r.description) + '</div></div>' +
        '</article>'
      );
    }).join('');

    container.querySelectorAll('.finding-card[data-rule-id]').forEach(function (card) {
      function toggleRule() {
        const rid = card.getAttribute('data-rule-id');
        activeRuleFilter = activeRuleFilter === rid ? '' : rid;
        renderFindings(currentAnalysis.findings);
        renderTable();
      }
      card.addEventListener('click', toggleRule);
      card.addEventListener('keydown', function (e) {
        if (e.key === 'Enter' || e.key === ' ') {
          e.preventDefault();
          toggleRule();
        }
      });
    });
  }

  function renderIocs(iocs) {
    const host = document.getElementById('ioc-chips');
    if (!host || !iocs) return;
    const chips = [];
    iocs.ips.slice(0, 8).forEach((ip) => chips.push('IP: ' + ip.value + ' (' + ip.count + ')'));
    iocs.actors.slice(0, 6).forEach((a) => chips.push('UPN: ' + a.value));
    iocs.userAgents.slice(0, 4).forEach((ua) => chips.push('UA: ' + ua.value.slice(0, 48)));
    iocs.suspiciousTargets.slice(0, 5).forEach((t) => chips.push('Target: ' + t.slice(0, 52)));

    host.innerHTML = chips.length
      ? chips.map((c) => '<span class="ioc-chip">' + escapeHtml(c) + '</span>').join('')
      : '<span class="ioc-chip">No IOCs extracted yet</span>';
  }

  function openInspectorModal(record) {
    const backdrop = document.getElementById('inspector-modal');
    const titleEl = document.getElementById('modal-title');
    const bodyEl = document.getElementById('modal-body');
    if (!backdrop || !bodyEl) return;

    if (titleEl) titleEl.textContent = record.operation + ' · ' + (record.timestamp || 'Event #' + (record.index + 1));

    const ruleHints = record.detections.length
      ? '<div class="answer-box" style="margin-bottom:16px;"><div class="answer-box-label">Triggered Rules: ' + escapeHtml(record.detections.join(', ')) + '</div><div><strong>Actor:</strong> ' + escapeHtml(record.actor) + ' | <strong>IP:</strong> ' + escapeHtml(record.clientIp || 'N/A') + '</div></div>'
      : '';

    const flatRows = Object.keys(record.flat).sort().map(function (k) {
      return '<tr><td style="font-weight:700;width:36%;">' + escapeHtml(k) + '</td><td>' + escapeHtml(record.flat[k]) + '</td></tr>';
    }).join('');

    bodyEl.innerHTML =
      ruleHints +
      '<h4 style="margin:0 0 8px;">Flattened AuditData &amp; Fields</h4>' +
      '<table class="doc-table" style="font-family:var(--font-mono);font-size:0.8rem;"><thead><tr><th>Key</th><th>Value</th></tr></thead><tbody>' + flatRows + '</tbody></table>' +
      '<h4 style="margin:18px 0 8px;">Raw Event JSON</h4>' +
      '<pre style="background:#0f172a;color:#e2e8f0;padding:12px;border-radius:8px;overflow-x:auto;font-size:0.78rem;">' + escapeHtml(JSON.stringify(record.raw, null, 2)) + '</pre>';

    backdrop.classList.add('is-open');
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
      if (src !== 'all' && r.sourceType !== src) return false;
      if (q && r.searchBlob.indexOf(q) === -1 && r.actor.toLowerCase().indexOf(q) === -1 && r.operation.toLowerCase().indexOf(q) === -1) return false;
      return true;
    });

    if (countLabel) {
      countLabel.textContent = 'Showing ' + filtered.length + ' of ' + currentAnalysis.records.length + ' events' + (activeRuleFilter ? ' (filtered by ' + activeRuleFilter + ')' : '');
    }

    const slice = filtered.slice(0, 500);
    tbody.innerHTML = slice.map(function (r) {
      return (
        '<tr data-rec-idx="' + r.index + '">' +
        '<td>' + escapeHtml((r.timestamp || '').replace('T', ' ').replace('Z', 'Z')) + '</td>' +
        '<td><span class="sev-badge ' + escapeHtml(r.maxSeverity) + '">' + escapeHtml(r.detections.length ? r.detections.join(',') : 'clean') + '</span></td>' +
        '<td>' + escapeHtml(r.sourceType) + '</td>' +
        '<td><strong>' + escapeHtml(r.operation) + '</strong></td>' +
        '<td>' + escapeHtml(r.actor) + '</td>' +
        '<td>' + escapeHtml(r.clientIp || '-') + (r.location ? '<br><span style="color:var(--text-soft)">' + escapeHtml(r.location) + '</span>' : '') + '</td>' +
        '<td>' + escapeHtml((r.target || r.status || '-').slice(0, 90)) + '</td>' +
        '</tr>'
      );
    }).join('');

    if (filtered.length === 0) {
      tbody.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--text-soft);padding:24px;">No matching events for current filters.</td></tr>';
    }

    tbody.querySelectorAll('tr[data-rec-idx]').forEach(function (rowEl) {
      rowEl.addEventListener('click', function () {
        const idx = Number(rowEl.getAttribute('data-rec-idx'));
        const rec = currentAnalysis.records[idx];
        if (rec) openInspectorModal(rec);
      });
    });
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
    set('kpi-rules', summary.rulesTriggered);
  }

  function loadAndAnalyze(text, label) {
    const statusBanner = document.getElementById('parse-status');
    if (statusBanner) statusBanner.textContent = 'Parsing locally in browser (' + (label || 'pasted logs') + ')...';
    activeRuleFilter = '';

    runAnalysis(text).then(function (analysis) {
      currentAnalysis = analysis;
      updateSummary(analysis.summary);
      renderTimelineSvg(analysis.records);
      renderIpBreakdownSvg(analysis.iocs);
      renderFindings(analysis.findings);
      renderIocs(analysis.iocs);
      renderTable();

      if (statusBanner) {
        statusBanner.textContent = 'Parsed ' + analysis.summary.totalEvents + ' events & flattened ' + analysis.summary.flattenedKeys + ' unique AuditData keys locally (0 bytes uploaded).';
      }
      const resultsArea = document.getElementById('workbench-results');
      if (resultsArea) resultsArea.hidden = false;
    }).catch(function (err) {
      if (statusBanner) statusBanner.textContent = 'Could not parse input: ' + (err && err.message ? err.message : 'Invalid format');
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
      setTimeout(function () {
        pickerOpening = false;
      }, 350);
      fileInput.click();
    }

    function handleFiles(fileList) {
      const files = Array.from(fileList || []);
      if (files.length === 0) return;
      const statusBanner = document.getElementById('parse-status');
      if (statusBanner) statusBanner.textContent = 'Reading ' + files.length + ' local file(s) from disk...';
      Promise.all(files.map((f) => f.text())).then(function (contents) {
        loadAndAnalyze(contents, files.map((f) => f.name).join(', '));
      }).catch(function () {
        if (statusBanner) statusBanner.textContent = 'Could not read selected file(s) from local disk.';
      });
    }

    if (selectFilesBtn) {
      selectFilesBtn.addEventListener('click', function (e) {
        e.stopPropagation();
      });
    }

    dropzone.addEventListener('click', function (e) {
      if (e.target === fileInput || (e.target && e.target.closest && e.target.closest('label[for="log-file-input"]'))) {
        return;
      }
      openFilePickerSafe();
    });

    dropzone.addEventListener('keydown', function (e) {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        openFilePickerSafe();
      }
    });

    dropzone.addEventListener('dragover', function (e) {
      e.preventDefault();
      dropzone.classList.add('is-dragover');
    });

    dropzone.addEventListener('dragleave', function () {
      dropzone.classList.remove('is-dragover');
    });

    dropzone.addEventListener('drop', function (e) {
      e.preventDefault();
      dropzone.classList.remove('is-dragover');
      if (e.dataTransfer && e.dataTransfer.files) {
        handleFiles(e.dataTransfer.files);
      }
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
        loadAndAnalyze(pasteBox.value, 'Pasted Log Snippet');
      });
    }

    if (clearBtn) {
      clearBtn.addEventListener('click', function () {
        if (pasteBox) pasteBox.value = '';
        currentAnalysis = null;
        activeRuleFilter = '';
        const resultsArea = document.getElementById('workbench-results');
        if (resultsArea) resultsArea.hidden = true;
        const statusBanner = document.getElementById('parse-status');
        if (statusBanner) statusBanner.textContent = 'Ready. All analysis runs locally in browser memory.';
      });
    }

    function setActiveSampleButton(key) {
      document.querySelectorAll('.sample-bar [data-sample-key]').forEach(function (b) {
        if (b.getAttribute('data-sample-key') === key) {
          b.classList.add('is-active');
        } else {
          b.classList.remove('is-active');
        }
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

        if (btn.closest('.hero-section')) {
          const wb = document.getElementById('workbench');
          if (wb) {
            const y = wb.getBoundingClientRect().top + window.pageYOffset - 76;
            window.scrollTo({ top: Math.max(0, y), behavior: 'smooth' });
          }
        }
      });
    });

    ['filter-search', 'filter-severity', 'filter-source'].forEach(function (id) {
      const el = document.getElementById(id);
      if (el) el.addEventListener('input', renderTable);
      if (el && el.tagName === 'SELECT') el.addEventListener('change', renderTable);
    });

    const expCsv = document.getElementById('btn-export-csv');
    const expJson = document.getElementById('btn-export-json');
    const expMd = document.getElementById('btn-export-md');

    if (expCsv) {
      expCsv.addEventListener('click', function () {
        if (!currentAnalysis) return;
        downloadBlob('auditvane-flattened-ual.csv', 'text/csv;charset=utf-8', window.AuditVaneEngine.toFlattenedCsv(currentAnalysis.records));
      });
    }
    if (expJson) {
      expJson.addEventListener('click', function () {
        if (!currentAnalysis) return;
        const payload = { summary: currentAnalysis.summary, iocs: currentAnalysis.iocs, findings: currentAnalysis.findings };
        downloadBlob('auditvane-iocs-summary.json', 'application/json', JSON.stringify(payload, null, 2));
      });
    }
    if (expMd) {
      expMd.addEventListener('click', function () {
        if (!currentAnalysis) return;
        downloadBlob('auditvane-incident-report.md', 'text/markdown;charset=utf-8', window.AuditVaneEngine.toMarkdownReport(currentAnalysis));
      });
    }

    const modal = document.getElementById('inspector-modal');
    const closeBtn = document.getElementById('modal-close-btn');
    if (closeBtn && modal) {
      closeBtn.addEventListener('click', function () {
        modal.classList.remove('is-open');
      });
      modal.addEventListener('click', function (e) {
        if (e.target === modal) modal.classList.remove('is-open');
      });
    }

    // Auto-load Sample 1 so first-time visitors immediately see live flattened telemetry & charts!
    if (window.AuditVaneSamples && window.AuditVaneSamples.bec) {
      setActiveSampleButton('bec');
      loadAndAnalyze(window.AuditVaneSamples.bec.content, window.AuditVaneSamples.bec.label);
    }
  });
})();

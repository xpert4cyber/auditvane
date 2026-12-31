(function () {
  'use strict';

  function escapeHtml(str) {
    return String(str === null || str === undefined ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function copyWithFeedback(text, btn) {
    if (!navigator.clipboard || !navigator.clipboard.writeText) {
      btn.textContent = 'Select manually';
      setTimeout(function () { btn.textContent = 'Copy'; }, 1600);
      return;
    }
    const orig = btn.textContent;
    navigator.clipboard.writeText(text).then(function () {
      btn.textContent = 'Copied';
      setTimeout(function () { btn.textContent = orig; }, 1400);
    }).catch(function () {
      btn.textContent = 'Select manually';
      setTimeout(function () { btn.textContent = orig; }, 1600);
    });
  }

  // Cap tool output containers at 11 visible rows/items with glassy scrollbar when >11
  function applyScrollCap(container, itemSelector, opts) {
    if (!container) return;
    const maxItems = (opts && opts.maxItems) || 11;
    const allItems = Array.from(container.querySelectorAll(itemSelector));
    const visibleItems = allItems.filter(function (el) {
      return el.style.display !== 'none' && !el.hidden && !el.querySelector('.empty-cell');
    });

    if (visibleItems.length <= maxItems) {
      container.classList.remove('is-glass-scroll');
      container.style.maxHeight = '';
      return;
    }

    if (container.offsetParent === null && container.getClientRects().length === 0) {
      container.classList.add('is-glass-scroll');
      return;
    }

    container.style.maxHeight = '';
    container.classList.add('is-glass-scroll');

    let height = 0;
    const cs = window.getComputedStyle(container);
    const padTop = parseFloat(cs.paddingTop) || 0;
    const padBottom = parseFloat(cs.paddingBottom) || 0;
    const borderY = (parseFloat(cs.borderTopWidth) || 0) + (parseFloat(cs.borderBottomWidth) || 0);
    const hBarH = container.scrollWidth > container.clientWidth + 1 ? 8 : 0;

    if (opts && opts.mode === 'grid') {
      const containerRect = container.getBoundingClientRect();
      const nthItem = visibleItems[maxItems - 1];
      const itemBottom = nthItem.getBoundingClientRect().bottom - containerRect.top + container.scrollTop;
      height = Math.ceil(itemBottom + padBottom + borderY + 2);
    } else {
      const hasThead = (!opts || opts.isTable !== false) && !!container.querySelector('thead');
      const thead = hasThead ? container.querySelector('thead') : null;
      const headH = thead ? thead.getBoundingClientRect().height : 0;
      let rowsH = 0;
      for (let i = 0; i < maxItems; i++) {
        rowsH += visibleItems[i].getBoundingClientRect().height;
      }
      height = Math.ceil(headH + rowsH + padTop + padBottom + borderY + hBarH + 1);
    }

    if (height > 60) {
      container.style.maxHeight = height + 'px';
    }
  }
  window.AuditVaneApplyScrollCap = applyScrollCap;

  document.addEventListener('DOMContentLoaded', function () {

    const menuBtn = document.getElementById('mobile-menu-btn');
    const drawer = document.getElementById('mobile-drawer');
    const drawerBackdrop = document.getElementById('mobile-drawer-backdrop');
    const drawerClose = document.getElementById('mobile-drawer-close');
    function setDrawer(open) {
      if (!drawer) return;
      drawer.hidden = !open;
      if (drawerBackdrop) drawerBackdrop.hidden = !open;
      if (menuBtn) menuBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
    }
    if (menuBtn && drawer) {
      menuBtn.addEventListener('click', function () { setDrawer(drawer.hidden); });
      if (drawerClose) drawerClose.addEventListener('click', function () { setDrawer(false); });
      if (drawerBackdrop) drawerBackdrop.addEventListener('click', function () { setDrawer(false); });
      drawer.querySelectorAll('a').forEach(function (a) {
        a.addEventListener('click', function () { setDrawer(false); });
      });
    }

    // Header mega-menus & dropdowns: hover-safe grace delay + click/keyboard accessible
    const dropdowns = Array.from(document.querySelectorAll('.nav-dropdown'));
    let closeTimer = null;
    function cancelCloseTimer() {
      if (closeTimer) {
        clearTimeout(closeTimer);
        closeTimer = null;
      }
    }
    function closeAllDropdowns() {
      cancelCloseTimer();
      dropdowns.forEach(function (d) {
        d.classList.remove('is-open');
        const trig = d.querySelector('.nav-drop-trigger');
        if (trig) trig.setAttribute('aria-expanded', 'false');
      });
    }
    function openDropdown(d) {
      cancelCloseTimer();
      dropdowns.forEach(function (other) {
        if (other !== d) {
          other.classList.remove('is-open');
          const ot = other.querySelector('.nav-drop-trigger');
          if (ot) ot.setAttribute('aria-expanded', 'false');
        }
      });
      d.classList.add('is-open');
      const trig = d.querySelector('.nav-drop-trigger');
      if (trig) trig.setAttribute('aria-expanded', 'true');
    }
    function scheduleCloseDropdowns() {
      cancelCloseTimer();
      closeTimer = setTimeout(closeAllDropdowns, 180);
    }
    const supportsHover = !window.matchMedia || window.matchMedia('(hover: hover)').matches;
    dropdowns.forEach(function (d) {
      const trig = d.querySelector('.nav-drop-trigger');
      if (!trig) return;
      if (supportsHover) {
        d.addEventListener('mouseenter', function () { openDropdown(d); });
        d.addEventListener('mouseleave', scheduleCloseDropdowns);
      }
      d.addEventListener('focusin', function () { openDropdown(d); });
      d.addEventListener('focusout', function (e) {
        if (!d.contains(e.relatedTarget)) scheduleCloseDropdowns();
      });
      d.querySelectorAll('.mega-dropdown a, .std-dropdown a').forEach(function (link) {
        link.addEventListener('click', function () { closeAllDropdowns(); });
      });
      trig.addEventListener('click', function (e) {
        if (trig.tagName === 'BUTTON' || (window.matchMedia && window.matchMedia('(hover: none)').matches)) {
          e.preventDefault();
          const willOpen = !d.classList.contains('is-open');
          closeAllDropdowns();
          if (willOpen) openDropdown(d);
        }
      });
    });
    document.addEventListener('click', function (e) {
      if (!e.target.closest('.nav-dropdown')) closeAllDropdowns();
    });

    // Quick Search modal (Search icon & Ctrl+K)
    const searchBtn = document.getElementById('header-search-btn');
    const searchModal = document.getElementById('quick-search-modal');
    const searchClose = document.getElementById('quick-search-close');
    const searchInput = document.getElementById('quick-search-input');
    function setQuickSearch(open) {
      if (!searchModal) return;
      searchModal.hidden = !open;
      if (open && searchInput) setTimeout(function () { searchInput.focus(); }, 20);
    }
    if (searchBtn && searchModal) {
      searchBtn.addEventListener('click', function () { setQuickSearch(true); });
      if (searchClose) searchClose.addEventListener('click', function () { setQuickSearch(false); });
      searchModal.addEventListener('click', function (e) { if (e.target === searchModal) setQuickSearch(false); });
      searchModal.querySelectorAll('a').forEach(function (a) {
        a.addEventListener('click', function () { setQuickSearch(false); });
      });
    }
    document.addEventListener('keydown', function (e) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        if (searchModal) {
          e.preventDefault();
          setQuickSearch(searchModal.hidden);
        }
      } else if (e.key === 'Escape') {
        closeAllDropdowns();
        setDrawer(false);
        setQuickSearch(false);
      }
    });

    // Progressive enhancement: Copy Code button on article <pre><code> blocks
    document.querySelectorAll('.article-main pre').forEach(function (pre) {
      const code = pre.querySelector('code');
      if (!code || pre.parentElement.classList.contains('code-block-wrap')) return;
      const wrap = document.createElement('div');
      wrap.className = 'code-block-wrap';
      pre.parentNode.insertBefore(wrap, pre);
      wrap.appendChild(pre);

      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'code-copy-btn';
      btn.textContent = 'Copy';
      btn.setAttribute('aria-label', 'Copy code snippet to clipboard');
      btn.addEventListener('click', function () {
        copyWithFeedback(code.textContent || '', btn);
      });
      wrap.appendChild(btn);
    });

    // Methodology page live filtering & KQL copy
    const methSearch = document.getElementById('method-search');
    const methSev = document.getElementById('method-severity');
    const methPack = document.getElementById('method-pack');
    const methSource = document.getElementById('method-source');
    const methCount = document.getElementById('method-visible-count');
    const methRows = document.querySelectorAll('#method-rules-tbody tr[data-rule-id]');

    if (methRows.length > 0) {
      function filterMethodRules() {
        const q = methSearch ? methSearch.value.trim().toLowerCase() : '';
        const sev = methSev ? methSev.value : 'all';
        const pack = methPack ? methPack.value : 'all';
        const src = methSource ? methSource.value : 'all';
        let visible = 0;

        methRows.forEach(function (row) {
          const rSev = row.getAttribute('data-severity') || '';
          const rPack = row.getAttribute('data-pack') || '';
          const rSrc = row.getAttribute('data-sources') || '';
          const rHay = row.getAttribute('data-search') || '';
          const show =
            (sev === 'all' || rSev === sev) &&
            (pack === 'all' || rPack === pack) &&
            (src === 'all' || rSrc.indexOf(src) !== -1) &&
            (!q || rHay.indexOf(q) !== -1);
          row.style.display = show ? '' : 'none';
          if (show) visible++;
        });

        if (methCount) methCount.textContent = String(visible);
        const methScroll = document.querySelector('#method-rules-tbody') && document.querySelector('#method-rules-tbody').closest('.table-scroll');
        if (methScroll) applyScrollCap(methScroll, '#method-rules-tbody tr[data-rule-id]');
      }

      if (methSearch) methSearch.addEventListener('input', filterMethodRules);
      if (methSev) methSev.addEventListener('change', filterMethodRules);
      if (methPack) methPack.addEventListener('change', filterMethodRules);
      if (methSource) methSource.addEventListener('change', filterMethodRules);
      filterMethodRules();
      window.addEventListener('resize', filterMethodRules, { passive: true });

      try {
        const params = new URLSearchParams(window.location.search);
        if (params.get('q') && methSearch) methSearch.value = params.get('q');
        if (params.get('severity') && methSev) methSev.value = params.get('severity');
        if (params.get('pack') && methPack) methPack.value = params.get('pack');
        if (params.get('source') && methSource) methSource.value = params.get('source');
        if (params.get('q') || params.get('severity') || params.get('pack') || params.get('source')) {
          filterMethodRules();
        }
      } catch (_) {}

      document.querySelectorAll('button[data-copy-kql]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          copyWithFeedback(btn.getAttribute('data-copy-kql') || '', btn);
        });
      });
    }

    // Scaled Guides Hub live filter & search (supports 500+ guides cleanly via search-index.json + crawlable sections)
    const guideSearch = document.getElementById('guides-search-input');
    const pillarTabs = document.querySelectorAll('.pillar-tab');
    const guideCountEl = document.getElementById('guides-visible-count');
    const dirSections = document.querySelectorAll('.guide-dir-section');
    const resultsPanel = document.getElementById('guides-search-results');
    const resultsGrid = document.getElementById('guides-search-grid');
    const loadMoreBtn = document.getElementById('guides-load-more');
    const legacyGrid = document.getElementById('guides-hub-grid');

    if (guideSearch || pillarTabs.length > 0) {
      let activePillar = 'all';
      const tabsContainer = document.querySelector('.pillar-tabs');
      let indexData = null;
      let indexLoading = false;
      let currentMatches = [];
      let shownLimit = 36;
      const PAGE_SIZE = 36;

      function ensureSearchIndex(cb) {
        if (indexData) {
          cb(indexData);
          return;
        }
        const indexUrl = guideSearch ? guideSearch.getAttribute('data-index-url') : '';
        if (!indexUrl || indexLoading) return;
        indexLoading = true;
        fetch(indexUrl)
          .then(function (r) { return r.ok ? r.json() : []; })
          .then(function (data) {
            indexData = Array.isArray(data) ? data : [];
            indexLoading = false;
            cb(indexData);
          })
          .catch(function () {
            indexData = [];
            indexLoading = false;
            cb(indexData);
          });
      }

      function renderSearchMatches(basePrefix) {
        if (!resultsPanel || !resultsGrid) return;
        const slice = currentMatches.slice(0, shownLimit);
        resultsGrid.innerHTML = slice.map(function (g) {
          return (
            '<article class="info-card guide-card">' +
            '<span class="pillar-tag">' + escapeHtml(g.l) + '</span>' +
            '<h3><a href="' + escapeHtml((basePrefix || '') + g.s + '/') + '">' + escapeHtml(g.t) + '</a></h3>' +
            '<p>' + escapeHtml(g.d) + '</p>' +
            '<div class="related-meta">' + escapeHtml(g.m) + ' · ' + escapeHtml(g.r) + '</div>' +
            '</article>'
          );
        }).join('');

        if (currentMatches.length === 0) {
          resultsGrid.innerHTML = '<p style="color:var(--text-muted);margin:0;">No guides match your filter. Try a broader term like <code>InboxRule</code>, <code>AADSTS50074</code>, <code>MailItemsAccessed</code>, or <code>KQL</code>.</p>';
        }
        if (loadMoreBtn) {
          loadMoreBtn.hidden = currentMatches.length <= shownLimit;
          loadMoreBtn.textContent = 'Show More Guides (' + (currentMatches.length - shownLimit) + ' remaining)';
        }
        resultsPanel.hidden = false;
        applyScrollCap(resultsGrid, 'article.guide-card', { mode: 'grid', isTable: false });
      }

      function filterDirectoryFallback(query) {
        let visible = 0;
        if (legacyGrid) {
          legacyGrid.querySelectorAll('.guide-card').forEach(function (card) {
            const pillar = card.getAttribute('data-pillar') || '';
            const text = (card.getAttribute('data-search') || '').toLowerCase();
            const show = (activePillar === 'all' || pillar === activePillar) && (!query || text.indexOf(query) !== -1);
            card.style.display = show ? '' : 'none';
            if (show) visible++;
          });
        } else if (dirSections.length > 0) {
          dirSections.forEach(function (sec) {
            const secPillar = sec.getAttribute('data-pillar') || '';
            const pillarOk = activePillar === 'all' || secPillar === activePillar;
            let secVisible = 0;
            sec.querySelectorAll('.guide-dir-item').forEach(function (item) {
              const text = (item.getAttribute('data-search') || item.textContent || '').toLowerCase();
              const show = pillarOk && (!query || text.indexOf(query) !== -1);
              item.style.display = show ? '' : 'none';
              if (show) {
                secVisible++;
                visible++;
              }
            });
            sec.style.display = pillarOk && secVisible > 0 ? '' : 'none';
          });
        }
        if (guideCountEl) guideCountEl.textContent = String(visible);
      }

      function filterGuides() {
        const query = guideSearch ? guideSearch.value.trim().toLowerCase() : '';
        const basePrefix = guideSearch ? (guideSearch.getAttribute('data-link-prefix') || '') : '';

        if (resultsPanel && resultsGrid && query.length > 0 && guideSearch.getAttribute('data-index-url')) {
          ensureSearchIndex(function (items) {
            if (!items || items.length === 0) {
              if (resultsPanel) resultsPanel.hidden = true;
              filterDirectoryFallback(query);
              return;
            }
            dirSections.forEach(function (sec) { sec.style.display = 'none'; });
            const terms = query.split(/\s+/).filter(Boolean);
            currentMatches = items.filter(function (g) {
              if (activePillar !== 'all' && g.p !== activePillar) return false;
              const hay = (g.t + ' ' + g.d + ' ' + g.k + ' ' + g.m + ' ' + g.l).toLowerCase();
              return terms.every(function (term) { return hay.indexOf(term) !== -1; });
            });
            shownLimit = PAGE_SIZE;
            if (guideCountEl) guideCountEl.textContent = String(currentMatches.length);
            renderSearchMatches(basePrefix);
          });
          return;
        }

        if (resultsPanel) resultsPanel.hidden = true;
        filterDirectoryFallback(query);
      }

      function activatePillar(pillarId, shouldScroll) {
        let matchedTab = null;
        pillarTabs.forEach(function (t) {
          if (t.getAttribute('data-pillar') === pillarId) matchedTab = t;
        });
        if (!matchedTab) return false;

        pillarTabs.forEach(function (t) {
          t.classList.remove('is-active');
          t.setAttribute('aria-selected', 'false');
        });
        matchedTab.classList.add('is-active');
        matchedTab.setAttribute('aria-selected', 'true');
        activePillar = pillarId;
        filterGuides();

        if (shouldScroll && tabsContainer) {
          setTimeout(function () {
            const y = tabsContainer.getBoundingClientRect().top + window.pageYOffset - 72;
            window.scrollTo({ top: Math.max(0, y), behavior: 'smooth' });
          }, 15);
        }
        return true;
      }

      function syncFromHash(shouldScroll) {
        const rawHash = (window.location.hash || '').replace(/^#/, '').trim();
        if (rawHash && activatePillar(rawHash, shouldScroll)) {
          return true;
        }
        return false;
      }

      pillarTabs.forEach(function (tab) {
        tab.addEventListener('click', function () {
          const pid = tab.getAttribute('data-pillar') || 'all';
          activatePillar(pid, false);
          try {
            const nextUrl = pid === 'all' ? (window.location.pathname + window.location.search) : ('#' + pid);
            history.replaceState(null, '', nextUrl);
          } catch (_) {}
        });
      });

      if (loadMoreBtn) {
        loadMoreBtn.addEventListener('click', function () {
          shownLimit += PAGE_SIZE;
          const basePrefix = guideSearch ? (guideSearch.getAttribute('data-link-prefix') || '') : '';
          renderSearchMatches(basePrefix);
        });
      }

      if (guideSearch) {
        let debounceTimer = null;
        guideSearch.addEventListener('input', function () {
          clearTimeout(debounceTimer);
          debounceTimer = setTimeout(filterGuides, 90);
        });
      }

      syncFromHash(true);

      try {
        const qParam = new URLSearchParams(window.location.search).get('q');
        if (qParam && guideSearch) {
          guideSearch.value = qParam;
          filterGuides();
        }
      } catch (_) {}

      window.addEventListener('hashchange', function () {
        syncFromHash(true);
      });

      document.querySelectorAll('.site-footer a[href*="#"]').forEach(function (link) {
        link.addEventListener('click', function (e) {
          const hashPart = (link.getAttribute('href') || '').split('#')[1] || '';
          if (hashPart && activatePillar(hashPart, true)) {
            e.preventDefault();
            try {
              history.replaceState(null, '', '#' + hashPart);
            } catch (_) {}
          }
        });
      });
    }

    // FormSubmit contact form feedback & ?sent=true return banner
    const contactForm = document.getElementById('static-contact-form');
    const statusEl = document.getElementById('contact-status');
    if (statusEl && window.location.search.indexOf('sent=true') !== -1) {
      statusEl.textContent = 'Thank you — your message has been submitted to xpert4cyber@gmail.com.';
    }
    if (contactForm && statusEl) {
      contactForm.addEventListener('submit', function () {
        statusEl.textContent = 'Submitting message to xpert4cyber@gmail.com via FormSubmit...';
      });
    }

    // Circular Go-To-Top button with live scroll percentage & outline SVG progress ring
    const scrollTopBtn = document.getElementById('scroll-top-btn');
    if (scrollTopBtn) {
      const progressCircle = scrollTopBtn.querySelector('.scroll-top-progress');
      const pctEl = document.getElementById('scroll-top-pct');
      const radius = progressCircle ? (Number(progressCircle.getAttribute('r')) || 24) : 24;
      const circumference = 2 * Math.PI * radius;
      if (progressCircle) {
        progressCircle.style.strokeDasharray = circumference.toFixed(3);
      }

      let rafPending = false;
      function updateScrollProgress() {
        rafPending = false;
        const docEl = document.documentElement;
        const maxScroll = Math.max(0, docEl.scrollHeight - window.innerHeight);
        const scrollTop = Math.max(0, window.pageYOffset || docEl.scrollTop || 0);
        const ratio = maxScroll > 0 ? Math.min(1, scrollTop / maxScroll) : 0;
        const pct = Math.round(ratio * 100);

        if (progressCircle) {
          progressCircle.style.strokeDashoffset = (circumference * (1 - ratio)).toFixed(3);
        }
        if (pctEl) {
          pctEl.textContent = pct + '%';
        }
        scrollTopBtn.setAttribute('aria-label', 'Scroll back to top (' + pct + '%)');
        scrollTopBtn.classList.toggle('is-visible', maxScroll > 0 && scrollTop > 120);
      }

      function scheduleScrollUpdate() {
        if (rafPending) return;
        rafPending = true;
        window.requestAnimationFrame(updateScrollProgress);
      }

      window.addEventListener('scroll', scheduleScrollUpdate, { passive: true });
      window.addEventListener('resize', scheduleScrollUpdate, { passive: true });
      if (typeof ResizeObserver === 'function' && document.body) {
        new ResizeObserver(scheduleScrollUpdate).observe(document.body);
      }
      updateScrollProgress();

      scrollTopBtn.addEventListener('click', function () {
        const reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
        window.scrollTo({ top: 0, behavior: reduceMotion ? 'auto' : 'smooth' });
      });
    }
  });
})();

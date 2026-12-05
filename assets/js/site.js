(function () {
  'use strict';

  const THEME_KEY = 'auditvane_theme';
  const root = document.documentElement;

  function applyTheme(theme) {
    if (theme === 'dark') {
      root.setAttribute('data-theme', 'dark');
    } else {
      root.removeAttribute('data-theme');
    }
    const btn = document.getElementById('theme-toggle');
    if (btn) {
      btn.setAttribute('aria-pressed', theme === 'dark' ? 'true' : 'false');
      btn.title = theme === 'dark' ? 'Switch to Light Mode' : 'Switch to SOC Dark Mode';
      const labelEl = btn.querySelector('.theme-label');
      if (labelEl) labelEl.textContent = theme === 'dark' ? 'Light' : 'Dark SOC';
    }
  }

  let savedTheme = 'light';
  try {
    savedTheme = localStorage.getItem(THEME_KEY) || 'light';
  } catch (_) {}
  applyTheme(savedTheme);

  document.addEventListener('DOMContentLoaded', function () {
    applyTheme(savedTheme);

    const themeBtn = document.getElementById('theme-toggle');
    if (themeBtn) {
      themeBtn.addEventListener('click', function () {
        const current = root.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
        const next = current === 'dark' ? 'light' : 'dark';
        applyTheme(next);
        try {
          localStorage.setItem(THEME_KEY, next);
        } catch (_) {}
      });
    }

    const menuBtn = document.getElementById('mobile-menu-btn');
    const nav = document.getElementById('main-nav');
    if (menuBtn && nav) {
      menuBtn.addEventListener('click', function () {
        const isOpen = nav.classList.toggle('is-open');
        menuBtn.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
      });
    }

    // Guides Hub live filter & search
    const guideGrid = document.getElementById('guides-hub-grid');
    const guideSearch = document.getElementById('guides-search-input');
    const pillarTabs = document.querySelectorAll('.pillar-tab');
    const guideCountEl = document.getElementById('guides-visible-count');

    if (guideGrid) {
      let activePillar = 'all';
      const tabsContainer = document.querySelector('.pillar-tabs');

      function filterGuides() {
        const query = guideSearch ? guideSearch.value.trim().toLowerCase() : '';
        const cards = guideGrid.querySelectorAll('.guide-card');
        let visible = 0;
        cards.forEach(function (card) {
          const pillar = card.getAttribute('data-pillar') || '';
          const text = (card.getAttribute('data-search') || '').toLowerCase();
          const matchPillar = activePillar === 'all' || pillar === activePillar;
          const matchText = !query || text.indexOf(query) !== -1;
          const show = matchPillar && matchText;
          card.style.display = show ? '' : 'none';
          if (show) visible++;
        });
        if (guideCountEl) guideCountEl.textContent = String(visible);
      }

      function activatePillar(pillarId, shouldScroll) {
        let matchedTab = null;
        pillarTabs.forEach(function (t) {
          if (t.getAttribute('data-pillar') === pillarId) matchedTab = t;
        });
        if (!matchedTab) return false;

        pillarTabs.forEach((t) => t.classList.remove('is-active'));
        matchedTab.classList.add('is-active');
        activePillar = pillarId;
        filterGuides();

        if (shouldScroll && tabsContainer) {
          setTimeout(function () {
            const y = tabsContainer.getBoundingClientRect().top + window.pageYOffset - 92;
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

      if (guideSearch) {
        guideSearch.addEventListener('input', filterGuides);
      }

      // Apply pillar filter on initial load when arriving via /guides/#pillar-id
      syncFromHash(true);

      // Apply pillar filter when clicking footer/in-page links while already on /guides/
      window.addEventListener('hashchange', function () {
        syncFromHash(true);
      });

      // Handle clicking footer #pillar links smoothly when already on /guides/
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

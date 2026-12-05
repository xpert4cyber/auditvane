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

      pillarTabs.forEach(function (tab) {
        tab.addEventListener('click', function () {
          pillarTabs.forEach((t) => t.classList.remove('is-active'));
          tab.classList.add('is-active');
          activePillar = tab.getAttribute('data-pillar') || 'all';
          filterGuides();
        });
      });

      if (guideSearch) {
        guideSearch.addEventListener('input', filterGuides);
      }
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
  });
})();

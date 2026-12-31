/* ERTech AegisShield — Zero-Flash Dark / Light Theme Engine (Alt+T) */
'use strict';

(function () {
  const STORAGE_KEY = 'aegis_theme';

  function getSavedTheme() {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved === 'light' || saved === 'dark') return saved;
    } catch {}
    return 'dark';
  }

  function applyTheme(theme, persist) {
    const t = theme === 'light' ? 'light' : 'dark';
    document.documentElement.dataset.theme = t;
    if (persist) {
      try { localStorage.setItem(STORAGE_KEY, t); } catch {}
    }
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', t === 'light' ? '#f4f7fb' : '#05080f');

    const logoSrc = t === 'light' ? '/static/aegisshield-logo-light.svg' : '/static/aegisshield-logo.svg';
    document.querySelectorAll('img.theme-wordmark').forEach((img) => {
      if (img.getAttribute('src') !== logoSrc) img.setAttribute('src', logoSrc);
    });

    document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
      const isLight = t === 'light';
      btn.setAttribute('aria-pressed', String(isLight));
      btn.setAttribute('aria-label', isLight ? 'Switch to dark mode' : 'Switch to light mode');
      const icon = btn.querySelector('.theme-icon');
      const label = btn.querySelector('.theme-label');
      if (icon) icon.textContent = isLight ? '\u{1F319}' : '\u2600\uFE0F';
      if (label) label.textContent = isLight ? 'Dark' : 'Light';
      if (!icon && !label) btn.textContent = isLight ? '\u{1F319} Dark' : '\u2600\uFE0F Light';
    });
  }

  window.setAegisTheme = (theme) => applyTheme(theme, true);
  window.toggleAegisTheme = () => {
    const cur = document.documentElement.dataset.theme === 'light' ? 'light' : 'dark';
    const next = cur === 'light' ? 'dark' : 'light';
    applyTheme(next, true);
    if (typeof window.showToast === 'function') {
      window.showToast(`Switched to ${next === 'light' ? 'Light' : 'Dark'} Mode`);
    }
    return next;
  };

  function bind() {
    applyTheme(document.documentElement.dataset.theme || getSavedTheme(), false);
    document.querySelectorAll('[data-theme-toggle]').forEach((btn) => {
      btn.addEventListener('click', (e) => {
        e.preventDefault();
        window.toggleAegisTheme();
      });
    });
    document.addEventListener('keydown', (e) => {
      if (e.altKey && e.key.toLowerCase() === 't') {
        e.preventDefault();
        window.toggleAegisTheme();
      }
    });
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bind);
  else bind();
})();

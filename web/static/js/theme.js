/* ERTech AegisShield — Zero-Flash Dark / Light Theme Engine (Alt+T) */
'use strict';

(function () {
  const STORAGE_KEY = 'aegis_theme';

  const SUN_SVG =
    '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<circle cx="12" cy="12" r="4"></circle>' +
    '<path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"></path>' +
    '</svg>';
  const MOON_SVG =
    '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
    '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path>' +
    '</svg>';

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
    if (meta) meta.setAttribute('content', t === 'light' ? '#f4f6fa' : '#060a14');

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
      if (icon) icon.innerHTML = isLight ? MOON_SVG : SUN_SVG;
      if (label) label.textContent = isLight ? 'Dark' : 'Light';
      if (!icon && !label) btn.innerHTML = (isLight ? MOON_SVG : SUN_SVG) + (isLight ? ' Dark' : ' Light');
    });

    window.dispatchEvent(new CustomEvent('aegis-theme-change', { detail: { theme: t } }));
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

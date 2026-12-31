/* Byte — Quirky Viral AI Security Guardian Popup (XSS-Safe, Context-Aware) */
'use strict';

(function () {
  if (window.__byteInitialized) return;
  window.__byteInitialized = true;

  const scriptTag = document.currentScript;
  const MODE = (scriptTag && scriptTag.dataset.mode) || (document.querySelector('.sidebar') ? 'dashboard' : 'public');
  const IS_DASH = MODE === 'dashboard';
  const SNOOZE_KEY = 'byte_bubble_dismissed';

  const history = [];
  let isOpen = false;
  let activeView = 'overview';
  let lastSuggestions = null;

  function esc(val) {
    return String(val ?? '')
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll("'", '&#39;');
  }

  function formatRichText(raw) {
    // Strictly escape first, then apply safe minimal inline formatting
    let safe = esc(raw);
    safe = safe.replace(/`([^`]+)`/g, '<code>$1</code>');
    safe = safe.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
    safe = safe.replace(/\*([^*\n]+)\*/g, '<em>$1</em>');
    return safe;
  }

  function injectDOM() {
    const root = document.createElement('div');
    root.id = 'byte-root';
    root.className = 'byte-root' + (IS_DASH ? ' byte-left' : '');
    root.innerHTML = `
      <div class="byte-popup" id="byte-popup" role="dialog" aria-label="Byte AI Security Guardian">
        <div class="byte-popup-head">
          <img class="byte-popup-avatar" src="/static/byte-avatar.png" alt="Byte AI Avatar" />
          <div style="flex:1; min-width:0;">
            <div class="byte-popup-title">Byte <span style="color:#ff6b2b; font-size:0.74rem; font-weight:700;">AI GUARDIAN</span></div>
            <div class="byte-popup-sub"><span class="byte-online-dot"></span><span id="byte-status-line">Always guarding · Alt+A</span></div>
          </div>
          <button type="button" class="btn btn-sm" id="byte-btn-tips" title="Refresh smart suggestions">&#10024;</button>
          <button type="button" class="btn btn-sm" id="byte-btn-close" aria-label="Close Byte">&times;</button>
        </div>
        <div class="byte-chips" id="byte-chips"></div>
        <div class="byte-messages" id="byte-messages"></div>
        <form class="byte-input-bar" id="byte-form">
          <input id="byte-input" placeholder="Ask Byte anything about security or this suite..." autocomplete="off" maxlength="1000" />
          <button type="submit" class="btn btn-primary btn-sm">Ask</button>
        </form>
      </div>
      <div class="byte-fab-row">
        <button type="button" class="byte-fab" id="byte-fab" title="Ask Byte — AI Security Guardian (Alt+A)" aria-label="Open Byte AI Security Guardian">
          <img src="/static/byte-avatar.png" alt="Byte AI" />
          <span class="byte-badge hidden" id="byte-badge">0</span>
        </button>
        <div class="byte-bubble" id="byte-bubble" role="status">
          <div class="byte-bubble-top">
            <span class="byte-bubble-name">Byte · Tip</span>
            <button type="button" class="byte-bubble-close" id="byte-bubble-close" aria-label="Dismiss tip">&times;</button>
          </div>
          <div id="byte-bubble-text">Hey! Need a hand locking things down?</div>
        </div>
      </div>
    `;
    document.body.appendChild(root);
  }

  function execAction(actionType, target) {
    if (actionType === 'ask') {
      if (!isOpen) setOpen(true);
      sendMessage(target);
    } else if (actionType === 'view') {
      if (typeof window.switchView === 'function') window.switchView(target);
      else window.location.href = '/dashboard';
    } else if (actionType === 'modal') {
      if (target === 'add_host' && typeof window.openAddHostModal === 'function') window.openAddHostModal();
      else if (target === 'about' && typeof window.openAboutModal === 'function') window.openAboutModal();
    } else if (actionType === 'trigger') {
      const btn = document.getElementById(target);
      if (btn) btn.click();
    } else if (actionType === 'link') {
      if (target.startsWith('http')) window.open(target, '_blank');
      else window.location.href = target;
    }
  }

  function appendMessage(role, text, actions, source) {
    const list = document.getElementById('byte-messages');
    if (!list) return;
    const div = document.createElement('div');
    div.className = `byte-msg ${role === 'user' ? 'user' : 'bot'}`;
    div.innerHTML = formatRichText(text);
    if (Array.isArray(actions) && actions.length) {
      const actWrap = document.createElement('div');
      actWrap.className = 'byte-actions';
      actions.forEach((a) => {
        const b = document.createElement('button');
        b.type = 'button';
        b.className = 'byte-act-btn';
        b.textContent = a.label || a.title || 'Open';
        b.addEventListener('click', () => execAction(a.action_type, a.target));
        actWrap.appendChild(b);
      });
      div.appendChild(actWrap);
    }
    if (role !== 'user' && source) {
      const tag = document.createElement('div');
      tag.style.cssText = 'font-size:0.65rem;color:var(--dim);margin-top:6px;text-align:right;';
      tag.textContent = source === 'ollama' ? 'Byte · Live Local LLM' : 'Byte · Built-In Security Brain';
      div.appendChild(tag);
    }
    list.appendChild(div);
    list.scrollTop = list.scrollHeight;
  }

  function renderChips(suggestions) {
    const wrap = document.getElementById('byte-chips');
    if (!wrap) return;
    wrap.innerHTML = '';
    (suggestions || []).forEach((s) => {
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = 'byte-chip' + (s.priority === 'critical' ? ' priority-critical' : '');
      chip.title = s.quip || s.title;
      chip.textContent = s.label ? `${s.title}` : s.title;
      chip.addEventListener('click', () => {
        if (s.action_type === 'ask') sendMessage(s.target);
        else execAction(s.action_type, s.target);
      });
      wrap.appendChild(chip);
    });
  }

  function updateBubbleAndBadge(data) {
    lastSuggestions = data;
    const badge = document.getElementById('byte-badge');
    const count = Number(data.badge_count || 0);
    if (badge) {
      badge.textContent = String(count);
      badge.classList.toggle('hidden', count <= 0);
    }
    renderChips(data.suggestions || []);

    const bubble = document.getElementById('byte-bubble');
    const bText = document.getElementById('byte-bubble-text');
    if (bubble && bText) {
      bText.textContent = data.greeting || 'Hey! Need a hand securing anything?';
      bubble.className = `byte-bubble mood-${data.mood || 'playful'}`;
      const snoozed = sessionStorage.getItem(SNOOZE_KEY) === '1';
      if (!isOpen && !snoozed) {
        bubble.classList.add('show');
      }
    }
  }

  async function fetchSuggestions(viewName) {
    activeView = viewName || activeView || 'overview';
    const url = IS_DASH
      ? `/api/assistant/suggestions?view=${encodeURIComponent(activeView)}`
      : '/api/assistant/public-suggestions';
    try {
      const res = await fetch(url, { credentials: 'same-origin' });
      if (!res.ok) return;
      const data = await res.json();
      updateBubbleAndBadge(data);
    } catch {}
  }

  async function sendMessage(msgText) {
    const clean = String(msgText || '').trim();
    if (!clean) return;
    const input = document.getElementById('byte-input');
    const statusLine = document.getElementById('byte-status-line');
    if (input) input.value = '';
    appendMessage('user', clean);
    history.push({ role: 'user', content: clean });

    if (statusLine) statusLine.textContent = 'Byte is thinking...';
    const url = IS_DASH ? '/api/assistant/chat' : '/api/assistant/public-chat';
    try {
      const res = await fetch(url, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message: clean,
          view: activeView,
          history: history.slice(-6),
        }),
      });
      if (res.status === 401 && IS_DASH) {
        // Fallback to public endpoint cleanly if user hasn't logged in yet
        const pub = await fetch('/api/assistant/public-chat', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ message: clean, view: 'public', history: history.slice(-6) }),
        });
        const pd = await pub.json();
        appendMessage('bot', pd.reply, pd.suggested_actions, pd.source);
        history.push({ role: 'assistant', content: pd.reply });
      } else {
        const data = await res.json();
        if (!res.ok) throw new Error(data.detail || `HTTP ${res.status}`);
        appendMessage('bot', data.reply, data.suggested_actions, data.source);
        history.push({ role: 'assistant', content: data.reply });
      }
    } catch (err) {
      appendMessage('bot', `Oops, tripped over a cable (${err.message}). Try asking again!`);
    } finally {
      if (statusLine) statusLine.textContent = 'Always guarding · Alt+A';
    }
  }

  function setOpen(open) {
    isOpen = Boolean(open);
    const popup = document.getElementById('byte-popup');
    const bubble = document.getElementById('byte-bubble');
    if (popup) popup.classList.toggle('open', isOpen);
    if (bubble) {
      if (isOpen) bubble.classList.remove('show');
    }
    if (isOpen) {
      const list = document.getElementById('byte-messages');
      if (list && list.children.length === 0) {
        const intro = (lastSuggestions && lastSuggestions.greeting)
          || "Hey! I'm **Byte**, your quirky AI security sidekick. Ask me what to secure first, how any feature works, or let's crush some ransomware together!";
        appendMessage('bot', intro, (lastSuggestions && lastSuggestions.suggestions || []).slice(0, 3).map(s => ({
          label: s.label || s.title,
          action_type: s.action_type,
          target: s.target,
        })));
      }
      setTimeout(() => document.getElementById('byte-input')?.focus(), 40);
    }
  }

  window.toggleByteAssistant = () => setOpen(!isOpen);
  window.onByteViewChange = (view) => {
    activeView = view;
    fetchSuggestions(view);
  };

  function boot() {
    injectDOM();
    document.getElementById('byte-fab').addEventListener('click', () => setOpen(!isOpen));
    document.getElementById('byte-btn-close').addEventListener('click', () => setOpen(false));
    document.getElementById('byte-btn-tips').addEventListener('click', () => fetchSuggestions(activeView));
    document.getElementById('byte-bubble').addEventListener('click', (e) => {
      if (e.target.id === 'byte-bubble-close') return;
      setOpen(true);
    });
    document.getElementById('byte-bubble-close').addEventListener('click', (e) => {
      e.stopPropagation();
      sessionStorage.setItem(SNOOZE_KEY, '1');
      document.getElementById('byte-bubble').classList.remove('show');
    });
    document.getElementById('byte-form').addEventListener('submit', (e) => {
      e.preventDefault();
      sendMessage(document.getElementById('byte-input').value);
    });
    document.addEventListener('keydown', (e) => {
      if (e.altKey && e.key.toLowerCase() === 'a') {
        e.preventDefault();
        setOpen(!isOpen);
      } else if (e.key === 'Escape' && isOpen) {
        setOpen(false);
      }
    });

    fetchSuggestions(activeView);
    if (IS_DASH) {
      setInterval(() => {
        if (!document.hidden) fetchSuggestions(activeView);
      }, 60000);
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
  else boot();
})();

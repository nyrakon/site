// Nyrakon shared navigation, footer, fonts, and ACES API helpers.
// Uses pure DOM construction (no innerHTML with untrusted data) and HttpOnly cookies.

(function () {
  const HEAD_LINKS = [
    { rel: 'preconnect', href: 'https://fonts.googleapis.com' },
    { rel: 'preconnect', href: 'https://fonts.gstatic.com', crossorigin: '' },
    {
      rel: 'stylesheet',
      href: 'https://fonts.googleapis.com/css2?family=Archivo:wght@600;700&family=JetBrains+Mono:wght@400;500&family=Manrope:wght@400;600;700&display=swap',
    },
    { rel: 'icon', href: '/favicon.ico' },
  ];

  function ensureHead() {
    if (!document.querySelector('meta[charset]')) {
      const m = document.createElement('meta');
      m.setAttribute('charset', 'UTF-8');
      document.head.prepend(m);
    }
    if (!document.querySelector('meta[name="viewport"]')) {
      const m = document.createElement('meta');
      m.name = 'viewport';
      m.content = 'width=device-width, initial-scale=1.0';
      document.head.appendChild(m);
    }
    if (!document.querySelector('link[href*="styles.css"]')) {
      const l = document.createElement('link');
      l.rel = 'stylesheet';
      l.href = '/styles.css';
      document.head.appendChild(l);
    }
    for (const cfg of HEAD_LINKS) {
      if (document.head.querySelector(`link[href="${cfg.href}"]`)) continue;
      const l = document.createElement('link');
      for (const [k, v] of Object.entries(cfg)) {
        l.setAttribute(k, v);
      }
      document.head.appendChild(l);
    }
  }

  function currentPage() {
    const p = window.location.pathname;
    if (p === '/' || p === '/index.html') return 'home';
    if (p.startsWith('/plans')) return 'plans';
    if (p.startsWith('/tos')) return 'tos';
    if (p.startsWith('/login')) return 'login';
    if (p.startsWith('/register')) return 'register';
    if (p.startsWith('/account')) return 'account';
    return '';
  }

  function el(tag, props = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === 'className') node.className = v;
      else if (k === 'textContent') node.textContent = v;
      else if (k === 'dataset') Object.assign(node.dataset, v);
      else if (v !== null && v !== undefined) node.setAttribute(k, String(v));
    }
    for (const child of children) {
      if (typeof child === 'string') node.appendChild(document.createTextNode(child));
      else if (child) node.appendChild(child);
    }
    return node;
  }

  function renderHeader(session) {
    const active = currentPage();
    const isAuth = Boolean(session && session.authenticated);

    const navItems = [
      { id: 'home', href: '/', label: 'Home' },
      { id: 'plans', href: '/plans.html', label: 'Plans' },
      { id: 'tos', href: '/tos.html', label: 'Terms' },
    ];
    if (!isAuth) {
      navItems.push({ id: 'register', href: '/register.html', label: 'Register' });
    }

    const nav = el(
      'nav',
      { className: 'site-nav', 'aria-label': 'Primary' },
      navItems.map((item) =>
        el('a', {
          href: item.href,
          className: `nav-link${active === item.id ? ' active' : ''}`,
          textContent: item.label,
        })
      )
    );

    const ctaHref = isAuth ? '/account.html' : '/login.html';
    const ctaLabel = isAuth ? 'Account' : 'Sign In';
    const actions = el('div', { className: 'header-actions' }, [
      el('a', {
        href: ctaHref,
        className: 'btn btn-primary btn-sm',
        textContent: ctaLabel,
      }),
    ]);

    const menuBtn = el('button', {
      type: 'button',
      className: 'menu-toggle',
      'aria-label': 'Toggle navigation menu',
      'aria-expanded': 'false',
      'aria-controls': 'mobile-nav',
    });
    const svgNS = 'http://www.w3.org/2000/svg';
    const icon = document.createElementNS(svgNS, 'svg');
    icon.setAttribute('width', '20');
    icon.setAttribute('height', '20');
    icon.setAttribute('viewBox', '0 0 24 24');
    icon.setAttribute('fill', 'none');
    icon.setAttribute('stroke', 'currentColor');
    icon.setAttribute('stroke-width', '2');
    icon.setAttribute('stroke-linecap', 'round');
    const l1 = document.createElementNS(svgNS, 'line');
    l1.setAttribute('x1', '4'); l1.setAttribute('y1', '7'); l1.setAttribute('x2', '20'); l1.setAttribute('y2', '7');
    const l2 = document.createElementNS(svgNS, 'line');
    l2.setAttribute('x1', '4'); l2.setAttribute('y1', '12'); l2.setAttribute('x2', '20'); l2.setAttribute('y2', '12');
    const l3 = document.createElementNS(svgNS, 'line');
    l3.setAttribute('x1', '4'); l3.setAttribute('y1', '17'); l3.setAttribute('x2', '20'); l3.setAttribute('y2', '17');
    icon.append(l1, l2, l3);
    menuBtn.appendChild(icon);

    const header = el('header', { className: 'site-header' }, [
      el('div', { className: 'container header-inner' }, [
        el('a', { href: '/', className: 'brand', textContent: 'NYRAKON' }),
        nav,
        actions,
        menuBtn,
      ]),
    ]);

    const mobileItems = [
      ...navItems,
      isAuth
        ? { id: 'account', href: '/account.html', label: 'Account' }
        : { id: 'login', href: '/login.html', label: 'Sign In' },
    ];
    const mobileMenu = el(
      'div',
      { id: 'mobile-nav', className: 'mobile-menu', 'aria-label': 'Mobile navigation' },
      mobileItems.map((item) =>
        el('a', {
          href: item.href,
          className: active === item.id ? 'active' : '',
          textContent: item.label,
        })
      )
    );

    menuBtn.addEventListener('click', () => {
      const open = mobileMenu.classList.toggle('open');
      menuBtn.setAttribute('aria-expanded', String(open));
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && mobileMenu.classList.contains('open')) {
        mobileMenu.classList.remove('open');
        menuBtn.setAttribute('aria-expanded', 'false');
        menuBtn.focus();
      }
    });

    const existingHeader = document.querySelector('header.site-header');
    const existingMobile = document.querySelector('#mobile-nav');
    if (existingHeader) existingHeader.remove();
    if (existingMobile) existingMobile.remove();
    document.body.prepend(mobileMenu);
    document.body.prepend(header);
  }

  function renderFooter() {
    if (document.querySelector('footer.site-footer')) return;
    const footer = el('footer', { className: 'site-footer' }, [
      el('div', { className: 'container footer-inner' }, [
        el('a', { href: '/', className: 'brand', textContent: 'NYRAKON' }),
        el('nav', { className: 'footer-links', 'aria-label': 'Footer' }, [
          el('a', { href: '/', textContent: 'Home' }),
          el('a', { href: '/plans.html', textContent: 'Plans' }),
          el('a', { href: '/tos.html', textContent: 'Terms of Service' }),
          el('a', { href: '/register.html', textContent: 'Register' }),
          el('a', { href: '/login.html', textContent: 'Sign In' }),
          el('a', {
            href: 'https://discord.gg/cGJXc52Syz',
            target: '_blank',
            rel: 'noopener noreferrer',
            textContent: 'Discord',
          }),
        ]),
        el('span', {
          className: 'footer-copy',
          textContent: `© ${new Date().getFullYear()} Nyrakon`,
        }),
      ]),
    ]);
    document.body.appendChild(footer);
  }

  async function apiFetch(path, options = {}) {
    const method = (options.method || 'GET').toUpperCase();
    const headers = {
      'X-Requested-With': 'XMLHttpRequest',
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {}),
    };
    const cleanPath = String(path || '').split('?')[0];
    if (
      cleanPath.startsWith('/secure/') &&
      !headers['X-ACES-Proof'] &&
      window.NyrakonCrypto &&
      typeof window.NyrakonCrypto.buildProofHeader === 'function'
    ) {
      try {
        const proof = await window.NyrakonCrypto.buildProofHeader(method, `/api${cleanPath}`);
        if (proof) headers['X-ACES-Proof'] = proof;
      } catch {
        // Proceed without proof; server decides whether session requires it
      }
    }
    const res = await fetch(`/api${path}`, {
      credentials: 'include',
      ...options,
      method,
      headers,
    });
    let data = null;
    try {
      data = await res.json();
    } catch {
      data = null;
    }
    return { ok: res.ok, status: res.status, data };
  }

  async function getSessionStatus() {
    try {
      const res = await apiFetch('/session_status', { method: 'GET' });
      if (res.ok && res.data) return res.data;
    } catch {
      // Ignore offline/network error when rendering shell
    }
    return { authenticated: false };
  }

  function showNotice(container, message, type = 'info') {
    if (!container) return;
    container.className = `notice${type === 'error' ? ' notice-error' : type === 'success' ? ' notice-success' : type === 'warning' ? ' notice-warning' : ''}`;
    container.textContent = message;
    container.hidden = false;
  }

  function hideNotice(container) {
    if (!container) return;
    container.hidden = true;
    container.textContent = '';
  }

  function downloadTextFile(filename, content) {
    const blob = new Blob([content], { type: 'application/x-pem-file;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  async function copyText(text, buttonEl, defaultLabel) {
    try {
      await navigator.clipboard.writeText(text);
      if (buttonEl) {
        buttonEl.textContent = 'Copied';
        setTimeout(() => {
          buttonEl.textContent = defaultLabel;
        }, 1600);
      }
      return true;
    } catch {
      if (buttonEl) {
        buttonEl.textContent = 'Copy failed';
        setTimeout(() => {
          buttonEl.textContent = defaultLabel;
        }, 1600);
      }
      return false;
    }
  }

  ensureHead();

  window.Nyrakon = {
    el,
    apiFetch,
    getSessionStatus,
    refreshHeader: async () => {
      const s = await getSessionStatus();
      renderHeader(s);
      return s;
    },
    showNotice,
    hideNotice,
    downloadTextFile,
    copyText,
  };

  async function initShell() {
    renderHeader({ authenticated: false });
    renderFooter();
    const session = await getSessionStatus();
    renderHeader(session);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initShell);
  } else {
    initShell();
  }
})();
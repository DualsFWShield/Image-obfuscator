/**
 * dfws-bridge.js — DFWS-Core Integration Bridge for DFWBlur
 */

const CDN_BASE = (typeof window !== 'undefined' && window.__DFWS_CDN_BASE__)
  ? String(window.__DFWS_CDN_BASE__).replace(/\/+$/, '')
  : 'https://ui.dualsfwshield.be/DFWS-Core';

const [{ DFWSEngine }, { DFWSShell }] = await Promise.all([
  import(`${CDN_BASE}/js/dfws-engine.js`),
  import(`${CDN_BASE}/js/dfws-shell.js`)
]);

function syncLightDark(state) {
  if (!state) return;
  const isLight = state.scheme === 'light';
  document.body?.classList.toggle('light-mode', isLight);
  const toggleBtn = document.getElementById('theme-toggle');
  if (toggleBtn) toggleBtn.textContent = isLight ? '☀️' : '🌙';
}

const initialState = DFWSEngine.init({
  appId: 'dfwblur',
  defaultStyle: 'liquid-glass',
  defaultPreset: 'dark-gold',
  accentColor: '#F59E0B',
  syncHubUrl: `${CDN_BASE}/sync-hub.html`
});

syncLightDark(initialState);

DFWSShell.init({
  appId: 'dfwblur',
  registryUrl: `${CDN_BASE}/apps-registry.json`
});

DFWSEngine.registerGlassTargets([
  { selector: '.app-header', kind: 'topbar', depth: 11, strength: 56, chromaticAberration: 3, blur: 2.5, saturate: 1.78, brightness: 1.06 },
  { selector: '.tabs-navigation', kind: 'bar', depth: 10, strength: 52, chromaticAberration: 3, blur: 2.5, saturate: 1.78, brightness: 1.06 },
  { selector: '.modal-box', kind: 'modal', depth: 14, strength: 62, chromaticAberration: 3, blur: 3.5, saturate: 1.8, brightness: 1.05 }
]);

const tabsNav = document.querySelector('.tabs-navigation');
if (tabsNav) {
  DFWSShell.attachSlidingPill(tabsNav, {
    itemSelector: '.tab-btn',
    activeClass: 'active',
    pillClass: 'dfws-nav-pill'
  });
}

const themeToggle = document.getElementById('theme-toggle');
if (themeToggle) {
  themeToggle.addEventListener('click', (e) => {
    e.stopImmediatePropagation();
    const cur = DFWSEngine.getState();
    DFWSEngine.setPreset(cur.scheme === 'light' ? 'dark-gold' : 'light');
  }, true);
}

DFWSEngine.onChange(syncLightDark);

document.getElementById('btn-dfwblur-switcher')?.addEventListener('click', () => {
  DFWSShell.openAppSwitcher();
});

document.getElementById('btn-dfwblur-appearance')?.addEventListener('click', () => {
  const overlay = DFWSShell.openModal({
    title: 'Apparence & Thème DFWBlur',
    content: '<div id="dfwblur-dfws-panel"></div>',
    footer: '<button type="button" class="dfws-btn dfws-btn--primary dfws-btn--sm" data-dfws-modal-close>Fermer</button>',
    size: 'lg'
  });
  const mount = overlay?.querySelector('#dfwblur-dfws-panel');
  if (mount) {
    DFWSEngine.renderSettingsPanel(mount, {
      onToast: (msg, type) => DFWSShell.toast(msg, { type })
    });
  }
});

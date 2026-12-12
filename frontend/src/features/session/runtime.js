import { createRouterTransport, sanitizeRouterInput } from './transport.js';

const DEFAULT_ROUTER_IP = '192.168.0.150';
const LS_IP = 'mullvadDash.routerIp';
const LS_USER = 'mullvadDash.username';
const LS_PASS = 'mullvadDash.password';
const LS_LOGGED_IN = 'mullvadDash.loggedIn';

/** @param {import('./types').SessionRuntimeHooks} hooks */
export function createSessionRuntime(hooks) {
  let login = { router: DEFAULT_ROUTER_IP, username: 'admin', password: '' };
  let snapshot = {
    authenticated: false, username: '', busy: false, status: '', error: false,
    heal: '', healWarning: false, poll: '', routerMeta: '', loginRevision: 0,
  };

  function publish(patch) {
    snapshot = { ...snapshot, ...patch };
    window.dispatchEvent(new Event('exitflow:session-state'));
  }

  function setAuthUi(authenticated, username = '') {
    document.body.classList.toggle('is-authenticated', authenticated);
    if (authenticated) document.body.classList.remove('is-agent-only');
    publish({ authenticated, username });
  }

  function setStatus(message, error = false) {
    publish({ status: message || '', error });
  }

  function clearSession(message = '', error = false) {
    login = { ...login, password: '' };
    try {
      localStorage.removeItem(LS_LOGGED_IN);
      localStorage.removeItem(LS_PASS);
    } catch { /* Private mode. */ }
    hooks.setBusy(false);
    setAuthUi(false);
    publish({
      loginRevision: snapshot.loginRevision + 1, routerMeta: '',
      heal: '', healWarning: false, poll: '', status: message, error,
    });
  }

  const transport = createRouterTransport({
    getLogin: () => login,
    getGeneration: hooks.getGeneration,
    forceLogout: hooks.forceLogout,
  });

  function loadSavedLogin() {
    let resume = false;
    try {
      const router = localStorage.getItem(LS_IP) || DEFAULT_ROUTER_IP;
      const username = localStorage.getItem(LS_USER);
      const password = localStorage.getItem(LS_PASS);
      resume = localStorage.getItem(LS_LOGGED_IN) === '1' && Boolean(username);
      login = { router, username: username || 'admin', password: password || '' };
    } catch {
      login = { router: DEFAULT_ROUTER_IP, username: 'admin', password: '' };
    }
    setAuthUi(false);
    return resume;
  }

  async function connect(credentials = login) {
    if (hooks.isBusy()) return;
    let cleaned;
    try {
      cleaned = sanitizeRouterInput(credentials.router);
    } catch (error) {
      setStatus(error.message || String(error), true);
      return;
    }
    login = { router: cleaned.display, username: credentials.username.trim(), password: credentials.password };
    publish({ loginRevision: snapshot.loginRevision + 1 });
    hooks.invalidateGeneration();
    const generation = hooks.getGeneration();
    const connection = { base: transport.getBaseUrl(), headers: transport.getAuthHeaders(false) };
    const current = () => generation === hooks.getGeneration();
    hooks.beforeConnect();
    hooks.setBusy(true);
    hooks.stopMonitoring();
    try {
      const loginUser = login.username;
      const loginPass = login.password;
      setStatus('در حال اتصال و بارگذاری بخش‌ها به صورت جداگانه...');
      publish({ heal: '', healWarning: false, poll: '' });
      const resource = await transport.apiFetch('/system/resource?.proplist=version,board-name', 'GET', null, 12000, connection).catch(error => {
        if (current() && /400|404|unknown/i.test(error.message)) return transport.apiFetch('/system/resource', 'GET', null, 12000, connection);
        throw error;
      });
      if (!current()) return;
      try {
        localStorage.setItem(LS_IP, cleaned.display);
        localStorage.setItem(LS_USER, loginUser);
        localStorage.setItem(LS_PASS, loginPass);
        localStorage.setItem(LS_LOGGED_IN, '1');
      } catch { /* Private mode. */ }
      setAuthUi(true, loginUser || 'admin');
      hooks.activateConnection();
      const info = Array.isArray(resource) ? (resource[0] || {}) : (resource || {});
      const version = info.version ? 'RouterOS ' + info.version : 'RouterOS';
      const board = info['board-name'] ? ' · ' + info['board-name'] : '';
      publish({ routerMeta: version + board });
      hooks.enableLive();
      hooks.setBusy(false);
      hooks.loadPanels(current);
    } catch (error) {
      if (!current()) return;
      if (/^HTTP 401:/.test(error.message || '')) {
        hooks.forceLogout(error.message, true);
        return;
      }
      if (!hooks.isMonitoring()) setAuthUi(false);
      setStatus(error.message || String(error), true);
      hooks.setBusy(false);
    }
  }

  async function factoryReset() {
    if (!snapshot.authenticated || hooks.isBusy()) return;
    const generation = hooks.getGeneration();
    const accepted = await hooks.confirmFactoryReset(login.router);
    if (!accepted || generation !== hooks.getGeneration() || !snapshot.authenticated || hooks.isBusy()) return;
    const connection = { base: transport.getBaseUrl(), headers: transport.getAuthHeaders(false) };
    hooks.setBusy(true);
    hooks.stopMonitoring();
    try {
      await hooks.resetDashboardStorage();
    } catch (error) {
      if (generation === hooks.getGeneration()) {
        hooks.setBusy(false);
        hooks.resumeMonitoring();
        setStatus('بازنشانی داشبورد انجام نشد. ' + error.message, true);
      }
      return;
    }
    if (generation !== hooks.getGeneration()) return;
    try {
      for (const key of Object.keys(localStorage)) {
        if (key.startsWith('mullvadDash.')) localStorage.removeItem(key);
      }
    } catch (error) {
      hooks.setBusy(false);
      hooks.resumeMonitoring();
      setStatus('دیتابیس پاک شد، اما پاک‌کردن تنظیمات مرورگر ناموفق بود. ' + error.message, true);
      return;
    }
    login = { router: DEFAULT_ROUTER_IP, username: 'admin', password: '' };
    hooks.forceLogout('داشبورد بازنشانی شد. در حال ارسال فرمان بازنشانی به روتر…', false);
    window.dispatchEvent(new Event('exitflow:factory-reset'));
    const resetGeneration = hooks.getGeneration();
    hooks.setBusy(true);
    try {
      await transport.apiFetch('/system/reset-configuration', 'POST', { 'no-defaults': 'no', 'skip-backup': 'no' }, 12000, connection);
      if (resetGeneration === hooks.getGeneration()) setStatus('فرمان بازنشانی کارخانه به روتر ارسال شد.');
    } catch (error) {
      if (resetGeneration === hooks.getGeneration()) {
        setStatus('داشبورد بازنشانی شد. روتر پاسخ قابل تأیید نداد. ' + error.message, true);
      }
    } finally {
      if (resetGeneration === hooks.getGeneration()) hooks.setBusy(false);
    }
  }

  const returnToLogin = () => {
    document.body.classList.remove('is-agent-only');
    publish({ loginRevision: snapshot.loginRevision + 1 });
  };
  window.addEventListener('exitflow:session-login', returnToLogin);
  const service = {
    ...transport,
    getSnapshot: () => snapshot,
    getLogin: () => ({ ...login }),
    connect, factoryReset,
    logout: () => hooks.forceLogout('از حساب خارج شدید.', false),
    publish, setAuthUi, setStatus, clearSession, loadSavedLogin,
    setHeal: (message, warning = false) => publish({ heal: message || '', healWarning: warning }),
    setPollStatus: message => publish({ poll: message || '' }),
    dispose: () => window.removeEventListener('exitflow:session-login', returnToLogin),
  };
  window.exitflowSession = service;
  return service;
}

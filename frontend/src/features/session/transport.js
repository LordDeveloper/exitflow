export function sanitizeRouterInput(input) {
  let raw = String(input ?? '').trim().replace(/\s+/g, '');
  if (!raw) throw new Error('آدرس روتر خالی است');
  const wantsHttps = /https:\/\//i.test(raw);
  raw = raw.replace(/^(?:https?:\/\/)+/gi, '').replace(/^\/+/, '');
  if (!raw) throw new Error('آدرس روتر نامعتبر است');
  let parsed;
  try {
    parsed = new URL((wantsHttps ? 'https://' : 'http://') + raw);
  } catch {
    throw new Error('آدرس روتر نامعتبر است');
  }
  if (!parsed.hostname) throw new Error('آدرس روتر نامعتبر است');
  return {
    origin: parsed.origin,
    base: parsed.origin + '/rest',
    display: parsed.protocol === 'https:' ? parsed.origin : parsed.host,
  };
}

export function basicAuthHeader(user, pass) {
  const bytes = new TextEncoder().encode(`${user}:${pass}`);
  let binary = '';
  bytes.forEach(byte => { binary += String.fromCharCode(byte); });
  return 'Basic ' + btoa(binary);
}

export function errorText(status, bodyText) {
  let detail = bodyText || '';
  try {
    const parsed = JSON.parse(bodyText);
    detail = parsed.detail || parsed.message || parsed.error || bodyText;
  } catch { /* The body is not JSON. */ }
  if (status === 401) return 'HTTP 401: نام کاربری یا رمز عبور رد شد';
  return `HTTP ${status}: ${detail || 'پاسخ نامعتبر از روتر'}`;
}

/** @param {import('./types').RouterTransportHooks} hooks */
export function createRouterTransport(hooks) {
  function getBaseUrl() {
    return sanitizeRouterInput(hooks.getLogin().router).base;
  }

  function getAuthHeaders(hasBody = false) {
    const login = hooks.getLogin();
    const headers = { Authorization: basicAuthHeader(login.username, login.password) };
    if (hasBody) headers['Content-Type'] = 'application/json';
    return headers;
  }

  async function apiFetch(endpoint, method = 'GET', body = null, timeoutMs = 12000, session = null) {
    const generation = hooks.getGeneration();
    const connection = session || { base: getBaseUrl(), headers: getAuthHeaders(false) };
    const hasBody = body != null;
    const opts = {
      method,
      headers: { ...connection.headers, ...(hasBody ? { 'Content-Type': 'application/json' } : {}) },
      cache: 'no-store',
      credentials: 'omit',
    };
    if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
      opts.signal = AbortSignal.timeout(timeoutMs);
    }
    if (hasBody) opts.body = JSON.stringify(body);
    let response;
    try {
      response = await fetch(connection.base + endpoint, opts);
    } catch (error) {
      if (error && ['TimeoutError', 'AbortError'].includes(error.name)) throw new Error('زمان اتصال به روتر تمام شد');
      throw new Error('اتصال به روتر برقرار نشد. سرویس www و www-cors را بررسی کنید');
    }
    const text = await response.text();
    if (!session && (generation !== hooks.getGeneration()
      || connection.base !== getBaseUrl()
      || connection.headers.Authorization !== getAuthHeaders(false).Authorization)) {
      throw new Error('اتصال به روتر تغییر کرد.');
    }
    if (!response.ok) {
      const message = errorText(response.status, text);
      if (response.status === 401 && !session) hooks.forceLogout(message, true);
      throw new Error(message);
    }
    if (!text) return method === 'GET' ? [] : true;
    try { return JSON.parse(text); } catch { return text; }
  }

  return { getBaseUrl, getAuthHeaders, apiFetch, sanitizeRouterInput, basicAuthHeader, errorText };
}

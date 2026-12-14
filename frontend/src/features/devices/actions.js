/** Device actions operate on card data and explicitly captured router sessions. */
export function createDeviceActions(hooks, domain, requests) {
  let operation = null;
  const warning = 'تغییر مسیر ممکن است اتصال بازی را قطع کند. ادامه می‌دهید؟';
  const current = session => requests.current(session);
  const feedback = (ip, message) => hooks.feedback(ip, message);

  function begin(session) {
    requests.assertCurrent(session);
    const token = { session };
    operation = token;
    hooks.setBusy(true);
    return token;
  }
  function finish(token) {
    if (operation !== token) return;
    operation = null;
    hooks.setBusy(false);
  }
  function invalidate() {
    if (operation) { operation = null; hooks.setBusy(false); }
  }
  async function refresh(session) {
    requests.assertCurrent(session);
    hooks.resetSpeedWindow();
    await hooks.refreshAll(session);
    requests.assertCurrent(session);
  }
  async function recover(session) {
    if (!current(session)) return;
    try { await hooks.refreshAll(session); } catch { /* Preserve the action error. */ }
  }
  function heal(result) {
    hooks.setHeal(result.notes.concat(result.warnings).join(' · '), result.warnings.length > 0);
  }

  async function applyClient(ip, targetValue) {
    const row = hooks.row(ip);
    if (!row) return;
    if (hooks.busy() || !hooks.monitoring()) { hooks.select(ip, row.assigned); return; }
    const session = requests.capture();
    const previous = row.assigned;
    const target = targetValue == null ? previous : targetValue;
    const changingSstp = hooks.isSstp(target) || hooks.isSstp(previous);
    if (changingSstp && target !== previous && !hooks.confirm(warning)) { hooks.select(ip, previous); return; }
    if (!current(session)) return;
    const gameOnly = hooks.gamePeer(ip) !== undefined && Boolean(target) && !hooks.clientModemKey(target) && !changingSstp;
    const token = begin(session);
    feedback(ip, 'در حال تغییر مسیر…');
    try {
      hooks.setStatus(gameOnly ? `در حال بردن ترافیک بازی ${ip} به ${target}...`
        : target ? `در حال اتصال ${ip} به ${target}...` : `در حال بازگرداندن ${ip} به اینترنت عادی...`);
      const result = await domain.assignClient(ip, target, row.host || ip, row.leaseId, row.dynamic, gameOnly, session);
      await refresh(session);
      hooks.select(ip, target);
      feedback(ip, gameOnly ? 'ترافیک بازی از خروجی جدید می‌رود' : 'مسیر تغییر کرد');
      heal(result);
      const where = hooks.routeLabel(target);
      hooks.setStatus(gameOnly ? `ترافیک بازی ${ip} از ${where} می‌رود و بقیه عادی ماند. ${result.removed} کانکشن بسته شد.`
        : `${ip} روی ${where} قرار گرفت و ${result.removed} کانکشن فعال بسته شد.`);
    } catch (error) {
      if (!current(session)) return;
      hooks.select(ip, previous);
      feedback(ip, error.message);
      await recover(session);
      if (current(session)) hooks.setStatus('خطا هنگام تغییر مسیر: ' + error.message, true);
    } finally { finish(token); }
  }

  async function applyGameSplit(ip, enabled, selection) {
    const row = hooks.row(ip);
    if (!row || hooks.busy() || !hooks.monitoring()) return;
    const session = requests.capture();
    const selected = selection || row.assigned || hooks.gamePeer(ip) || '';
    if (enabled && (!selected || hooks.clientModemKey(selected) || hooks.isSstp(selected) || hooks.lists(ip).some(hooks.isSstp))) {
      feedback(ip, 'اول اینترفیس خروجی را انتخاب کن');
      hooks.setStatus('برای ترافیک بازی، اول خروجی این کنسول را از فهرست کارت انتخاب کن.', true);
      return;
    }
    // Capture the target before refresh replaces the game's assignment map.
    const target = enabled ? selected : (hooks.gamePeer(ip) || selected);
    const host = row.host || ip;
    const token = begin(session);
    feedback(ip, enabled ? 'در حال محدود کردن ترافیک بازی…' : 'در حال بازگرداندن همهٔ ترافیک به خروجی…');
    try {
      const result = await domain.assignClient(ip, target, host, row.leaseId, row.dynamic, enabled, session);
      await refresh(session);
      hooks.select(ip, target);
      heal(result);
      const via = target || 'اینترنت عادی';
      hooks.setStatus(enabled ? `ترافیک بازی ${host} از ${via} می‌رود و بقیه عادی ماند. ${result.removed} کانکشن بسته شد.`
        : `همهٔ ترافیک ${host} از ${via} می‌رود. ${result.removed} کانکشن بسته شد.`);
      feedback(ip, enabled ? 'فقط ترافیک بازی از خروجی انتخاب‌شده' : 'همهٔ ترافیک از خروجی انتخاب‌شده');
    } catch (error) {
      if (!current(session)) return;
      feedback(ip, error.message);
      await recover(session);
      if (current(session)) hooks.setStatus('خطا هنگام تغییر مسیر بازی: ' + error.message, true);
    } finally { finish(token); }
  }

  async function applyIranBypass(ip, enabled) {
    const row = hooks.row(ip);
    if (!row || hooks.busy() || !hooks.monitoring()) return;
    const session = requests.capture();
    const token = begin(session);
    feedback(ip, 'در حال تنظیم مسیر ترافیک ایران…');
    try {
      const modem = await hooks.setIranBypass(ip, enabled, row, session);
      await refresh(session);
      const message = enabled ? 'ترافیک ایران از ' + modem + ' عبور می‌کند' : 'مسیر جداگانهٔ ترافیک ایران غیرفعال شد';
      feedback(ip, message);
      hooks.setStatus(message);
    } catch (error) {
      if (!current(session)) return;
      feedback(ip, error.message);
      await recover(session);
      if (current(session)) hooks.setStatus('خطا هنگام تنظیم مسیر ترافیک ایران: ' + error.message, true);
    } finally { finish(token); }
  }

  async function disconnectClient(ip) {
    if (hooks.busy() || !hooks.monitoring()) return;
    const session = requests.capture();
    const host = hooks.row(ip)?.host || ip;
    if (hooks.lists(ip).some(hooks.isSstp) && !hooks.confirm(warning)) return;
    if (!current(session)) return;
    const token = begin(session);
    try {
      hooks.setStatus(`در حال قطع مولواد برای ${host} (${ip})...`);
      const result = await domain.assignClient(ip, '', host, '', false, false, session);
      await refresh(session);
      hooks.select(ip, '');
      hooks.setStatus(`اتصال مولواد ${ip} قطع شد و ${result.removed} کانکشن فعال بسته شد.`);
    } catch (error) {
      if (current(session)) hooks.setStatus('خطا هنگام قطع اتصال: ' + error.message, true);
    } finally { finish(token); }
  }

  async function flushOnly(ip) {
    if (hooks.busy() || !hooks.monitoring()) return;
    const session = requests.capture();
    const token = begin(session);
    try {
      hooks.setStatus(`در حال بستن کانکشن‌های ${ip}...`);
      const removed = await domain.flushClientConnections(ip, undefined, session);
      await refresh(session);
      hooks.setStatus(removed ? `${removed} کانکشن فعال ${ip} بسته شد.` : `کانکشن فعالی برای ${ip} پیدا نشد.`);
    } catch (error) {
      if (current(session)) hooks.setStatus('خطا هنگام ریست کانکشن: ' + error.message, true);
    } finally { finish(token); }
  }

  async function applyAddClient(ip, sessionId) {
    const modal = hooks.addSession();
    if (!modal || modal.id !== sessionId || !hooks.addCurrent(modal)) return 'stale';
    if (!ip || hooks.busy()) return 'cancelled';
    const session = modal.connection;
    const row = hooks.candidate(ip);
    if (!row) throw new Error('این دستگاه دیگر در فهرست نیست.');
    if ((hooks.isSstp(modal.target) || hooks.isSstp(hooks.routeKey(row))) && !hooks.confirm(warning)) return 'cancelled';
    if (!hooks.addCurrent(modal)) return 'stale';
    const token = begin(session);
    try {
      const result = await domain.assignClient(ip, modal.target, hooks.displayName(row) || row.host, row.leaseId, Boolean(row.dynamic), false, session);
      if (!hooks.addCurrent(modal)) return 'stale';
      await refresh(session);
      if (!hooks.addCurrent(modal)) return 'stale';
      hooks.setStatus(`${ip} روی ${hooks.routeLabel(modal.target)} قرار گرفت و ${result.removed} کانکشن فعال بسته شد.`);
      return 'applied';
    } catch (error) {
      if (!hooks.addCurrent(modal)) return 'stale';
      hooks.setStatus('خطا هنگام افزودن کلاینت: ' + error.message, true);
      await recover(session);
      if (!hooks.addCurrent(modal)) return 'stale';
      throw error;
    } finally { finish(token); }
  }

  async function editClientName(ip) {
    const row = hooks.row(ip);
    if (!row || !hooks.monitoring()) return;
    const session = requests.capture();
    const identity = hooks.identity(row);
    const previous = hooks.name(identity) || '';
    const name = hooks.prompt('نام دلخواه دستگاه؛ برای بازگشت به نام اصلی، خالی بگذارید.', previous || row.host);
    if (name === null || !current(session)) return;
    const next = name.trim();
    if (next === previous || (!previous && next === row.host)) return;
    feedback(ip, 'در حال ذخیرهٔ نام…');
    try {
      const saved = await hooks.saveName({ identity, name: next });
      if (!current(session)) return;
      hooks.updateName(saved);
      hooks.render();
      feedback(ip, 'نام دستگاه ذخیره شد');
    } catch (error) { if (current(session)) feedback(ip, error.message); }
  }

  /** @param {Parameters<import('./types').ClientPanelBridge['action']>[0]} action
   * @param {Parameters<import('./types').ClientPanelBridge['action']>[1]} payload */
  async function action(action, payload) {
    const ip = payload.ip || '';
    try {
      if (action === 'assign') await applyClient(ip, payload.target || '');
      else if (action === 'game-split') await applyGameSplit(ip, Boolean(payload.enabled), payload.target);
      else if (action === 'iran-bypass') await applyIranBypass(ip, Boolean(payload.enabled));
      else if (action === 'ping') await hooks.openPing(ip, hooks.row(ip)?.host || ip);
      else if (action === 'flush') await flushOnly(ip);
      else if (action === 'disconnect') await disconnectClient(ip);
      else if (action === 'rename') await editClientName(ip);
      else if (action === 'add-client') await hooks.openAdd(payload.route || '');
    } catch (error) {
      hooks.setStatus(error.message || String(error), true);
    }
  }
  return { action, applyAddClient, applyClient, applyGameSplit, disconnectClient, flushOnly, editClientName, invalidate };
}

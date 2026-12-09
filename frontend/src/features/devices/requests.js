/** Router transactions retain one connection across every request and fallback. */
export function createDeviceRequests(hooks) {
  function capture() {
    const session = hooks.capture();
    assertCurrent(session);
    return session;
  }

  function current(session) {
    try { return hooks.current(session); } catch { return false; }
  }

  function assertCurrent(session) {
    if (!current(session)) throw new Error('اتصال به روتر تغییر کرد.');
  }

  function bind(session = capture()) {
    // An explicit null from a compatibility wrapper still starts a captured transaction.
    session ||= capture();
    async function apiFetch(path, method = 'GET', body = null, timeout = 12000) {
      assertCurrent(session);
      try {
        const result = await hooks.apiFetch(path, method, body, timeout, session);
        assertCurrent(session);
        return result;
      } catch (error) {
        assertCurrent(session);
        throw error;
      }
    }
    async function apiList(path) {
      try { return hooks.asList(await apiFetch(path)); }
      catch (error) {
        assertCurrent(session);
        if (path.includes('?.proplist=') && /400|404|unknown/i.test(error.message)) {
          return hooks.asList(await apiFetch(path.split('?')[0]));
        }
        throw error;
      }
    }
    async function deleteById(path, id) {
      try { await apiFetch(path + '/' + hooks.assertId(id), 'DELETE'); }
      catch (error) {
        assertCurrent(session);
        if (!/404|no such|not found/i.test(error.message)) throw error;
      }
    }
    async function moveItem(path, id) {
      const safe = hooks.assertId(id);
      let lastError;
      for (const body of [{ numbers: safe, destination: '0' }, { numbers: safe, destination: 0 }, { '.id': safe, destination: '0' }]) {
        try { await apiFetch(path + '/move', 'POST', body); return; }
        catch (error) {
          assertCurrent(session);
          if (/before itself/i.test(error.message)) return;
          lastError = error;
        }
      }
      throw new Error(`انتقال ${safe} ناموفق بود: ${lastError?.message || ''}`);
    }
    return { session, apiFetch, apiList, deleteById, moveItem, assertCurrent: () => assertCurrent(session) };
  }
  return { capture, current, assertCurrent, bind };
}

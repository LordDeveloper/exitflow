export function createInterfaceRequests({ live, capture, request, asList, assertId }) {
  const current = session => {
    if (!live.monitoring) return false;
    const active = capture();
    return session.base === active.base && session.generation === active.generation
      && session.headers.Authorization === active.headers.Authorization;
  };
  function assertCurrent(session) {
    if (!current(session)) throw new Error('اتصال به روتر تغییر کرد.');
  }
  function bind(session = capture()) {
    const send = async (path, method = 'GET', body = null, timeout = 12000) => {
      assertCurrent(session);
      const result = await request(path, method, body, timeout, session);
      assertCurrent(session);
      return result;
    };
    return {
      apiFetch: send,
      apiList: async path => {
        try { return asList(await send(path)); }
        catch (error) {
          assertCurrent(session);
          if (!String(path).includes('?.proplist=') || !/400|404|unknown/i.test(error.message)) throw error;
          return asList(await send(String(path).split('?')[0]));
        }
      },
      deleteById: async (path, id) => {
        try { return await send(path + '/' + assertId(id), 'DELETE'); }
        catch (error) { assertCurrent(session); if (!/404|no such|not found/i.test(error.message)) throw error; }
      },
    };
  }
  return { bind, current, assertCurrent };
}

export function createRelaySessionFactory(hooks) {
  return function startSession(connection = null) {
    if (!hooks.monitoring()) return null;
    const captured = connection || { base: hooks.base(), headers: hooks.headers(), generation: hooks.generation() };
    const generation = captured.generation ?? hooks.generation();
    const isCurrent = () => hooks.monitoring() && generation === hooks.generation()
      && hooks.base() === captured.base && hooks.headers().Authorization === captured.headers.Authorization;
    const check = () => { if (!isCurrent()) throw new Error('اتصال روتر تغییر کرد. وضعیت را دوباره بررسی کنید.'); };
    const request = async (path, method = 'GET', body = null, timeout = 12000) => {
      check();
      if (!/^\/(?:ping|interface(?:\/wireguard(?:\/peers)?)?|routing\/(?:table|rule)|ip\/(?:route|address|firewall\/(?:mangle|nat|filter|address-list|connection)))(?:\/|\?|$)/.test(path)) throw new Error('Unsupported relay endpoint.');
      const result = await hooks.request(path, method, body, timeout, captured);
      check();
      return result;
    };
    const read = async path => {
      try { return hooks.asList(await request(path)); }
      catch (error) {
        check();
        if (path.includes('?.proplist=') && /400|404|unknown/i.test(error.message)) return hooks.asList(await request(path.split('?')[0]));
        throw error;
      }
    };
    return { isCurrent, check, request, read, connection: captured };
  };
}

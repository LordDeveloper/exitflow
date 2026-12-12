import { truth } from './state.js';

export function createRelaySnapshot(store, hooks) {
  function latest(ping, traffic, now) {
    return [ping, traffic].filter(test => test?.checkedAt && ['ok', 'fail'].includes(test.state) && now - test.checkedAt <= hooks.displayMs)
      .sort((a, b) => b.checkedAt - a.checkedAt)[0];
  }
  function health(model, test, now) {
    if (model?.disabled) return { state: 'problem', text: 'آفلاین · خاموش' };
    if (model && !model.health.ok) return { state: 'problem', text: model.health.text || 'آفلاین' };
    if (test?.state === 'running') return { state: 'checking', text: 'در حال تست…' };
    if (test?.checkedAt && test.state !== 'error' && now - test.checkedAt <= hooks.displayMs) return test.state === 'ok' ? { state: 'ok', text: 'ارتباط برقرار' } : { state: 'problem', text: 'مشکل ارتباط' };
    return model ? { state: model.health.ok ? 'ok' : 'problem', text: model.health.ok ? 'آنلاین' : 'آفلاین' } : null;
  }
  function snapshot() {
    const context = hooks.context();
    const models = new Map(context.models.map(model => [model.name, model]));
    const now = Date.now();
    return {
      monitoring: context.monitoring, busy: hooks.busy(), session: context.generation,
      ready: Boolean(store.state.installed), uplinks: [...store.state.uplinks], upstream: context.upstream,
      uplinkLabels: Object.fromEntries([...new Set([...store.state.uplinks, ...store.state.policy.byIface.values(), context.upstream])]
        .filter(Boolean).map(name => [name, hooks.uplinkLabel?.(name) || name])),
      nodes: [...(store.state.installed?.values() || [])].map(iface => {
        const name = iface.name;
        const model = models.get(name);
        const test = context.pings.get(name);
        const traffic = context.traffic.get(name);
        const tunnel = test?.endpoint ? undefined : test;
        const recent = latest(tunnel, traffic, now);
        const state = health(model, recent || tunnel, now);
        const ping = test?.endpoint ? test : recent || test;
        return {
          id: iface['.id'], name, disabled: truth(iface.disabled),
          peer: iface.peer ? { id: iface.peer['.id'], endpoint: iface.peer['endpoint-address'] || '', publicKey: iface.peer['public-key'] || '' } : null,
          ping: hooks.lastPing(name),
          availability: truth(iface.disabled) ? 2 : ['fail', 'error'].includes(test?.state) ? 1 : test?.state === 'ok' || model?.health?.ok ? 0 : 1,
          state: state?.text || (truth(iface.disabled) ? 'خاموش' : 'روشن'), healthState: state?.state || '',
          handshake: model ? model.health.ageText || 'بدون هندشیک' : '—', endpoint: model?.health.endpoint || '—',
          clients: model ? String(model.clients.length) : '—',
          latency: model?.disabled ? 'خاموش' : ping?.avg || (ping?.state === 'fail' ? 'بی‌پاسخ' : test?.state === 'running' ? (test.endpoint ? '—' : 'در حال تست…') : test?.state === 'error' ? 'خطای تست' : '—'),
          rxSpeed: model ? hooks.speed(model.stats.rxSpeed) : '—', txSpeed: model ? hooks.speed(model.stats.txSpeed) : '—',
          rx: model ? hooks.bytes(model.stats.rx) : '', tx: model ? hooks.bytes(model.stats.tx) : '',
          exit: store.state.policy.byIface.get(name) || '', exitNote: store.note(name, context.upstream, hooks.uplinkLabel),
        };
      }),
    };
  }
  return { snapshot, latest, health };
}

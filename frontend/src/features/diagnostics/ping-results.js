import { ipOnly, asList } from '../../shared/router/utilities.js';
import { parseRosDuration } from '../../shared/router/formatting.js';
import { formatBytes } from '../devices/monitoring/traffic.js';

export function register(runtime) {
runtime.pingMilliseconds = function pingMilliseconds(value) {
    const raw = String(value ?? '').trim().toLowerCase();
    if (/^\d+(?:\.\d+)?$/.test(raw)) return Number(raw);
    if (/^(?:\d+:)?\d+:\d+(?:\.\d+)?$/.test(raw)) return parseRosDuration(raw) * 1000;
    if (!/^(?:\d+(?:\.\d+)?\s*(?:ms|us|µs|μs|ns|s)\s*)+$/.test(raw)) return null;
    const units = { s: 1000, ms: 1, us: .001, 'µs': .001, 'μs': .001, ns: .000001 };
    return [...raw.matchAll(/(\d+(?:\.\d+)?)\s*(ms|us|µs|μs|ns|s)/g)]
        .reduce((total, [, amount, unit]) => total + Number(amount) * units[unit], 0);
};

runtime.summarizePing = function summarizePing(payload) {
    const rows = asList(payload);
    const summary = rows.slice().reverse().find(row => row?.sent != null && row?.received != null);
    const samples = rows
        .filter(row => row && !/timeout|unreachable/i.test(String(row.status || '')))
        .map(row => runtime.pingMilliseconds(row.time ?? row.rtt))
        .filter(value => value != null);
    const sent = Number(summary?.sent ?? rows.filter(row => row?.seq != null).length) || 0;
    const received = Number(summary?.received ?? samples.length) || 0;
    const rtt = runtime.pingMilliseconds(summary?.['avg-rtt'] ?? summary?.['average-rtt'])
        ?? (samples.length ? samples.reduce((sum, sample) => sum + sample, 0) / samples.length
            : runtime.pingMilliseconds(summary?.['min-rtt']));
    const avg = received && rtt != null ? `${Number(rtt.toFixed(3))} ms` : '';
    return { sent: sent || received, received, avg };
};

runtime.paintPeerTest = function paintPeerTest(name) {
    const info = runtime.peerTests.get(name);
    if (!runtime.relayPingPaintPending) {
        runtime.relayPingPaintPending = true;
        requestAnimationFrame(() => {
            runtime.relayPingPaintPending = false;
            runtime.updateRelayCardStats();
        });
    }
};

runtime.readPeerTraffic = async function readPeerTraffic(name) {
    const rows = await runtime.apiList('/interface?.proplist=name,rx-byte,tx-byte');
    const iface = rows.find(row => row.name === name);
    const rx = Number(iface?.['rx-byte']);
    const tx = Number(iface?.['tx-byte']);
    if (!Number.isFinite(rx) || !Number.isFinite(tx)) throw new Error('شمارنده‌های اینترفیس در دسترس نیست');
    return { rx, tx };
};

runtime.peerPingTargetBusy = function peerPingTargetBusy(target) {
    return [...runtime.peerTests.values()].some(test => test.state === 'running' && test.target === target)
        || [...runtime.peerTrafficTests.values()].some(test => test.running && test.target === target);
};

runtime.testPeerTraffic = async function testPeerTraffic(name) {
    if (!runtime.monitoring || runtime.peerTrafficTests.get(name)?.running) return;
    if (runtime.peerTests.get(name)?.state === 'running') {
        runtime.setStatus('تست پینگ این نود هنوز تمام نشده.', true);
        return;
    }
    const target = '1.1.1.1';
    if (runtime.peerPingTargetBusy(target)) {
        runtime.setStatus('تست دیگری به همین مقصد در حال اجراست. بعد از پایان آن دوباره امتحان کن.', true);
        return;
    }
    runtime.peerTrafficTests.set(name, { running: true, target });
    runtime.updateRelayCardStats();
    try {
        const before = await runtime.readPeerTraffic(name);
        const result = await runtime.apiFetch('/ping', 'POST', {
            address: target, interface: name, count: '5', size: '1200'
        }, 15000);
        const after = await runtime.readPeerTraffic(name);
        const reply = runtime.summarizePing(result);
        const tx = Math.max(0, after.tx - before.tx);
        const rx = Math.max(0, after.rx - before.rx);
        runtime.peerTrafficTests.set(name, {
            state: reply.received ? 'ok' : 'fail',
            checkedAt: Date.now(),
            avg: reply.avg,
            text: `${reply.received} پاسخ · ارسال ${formatBytes(tx)} · دریافت ${formatBytes(rx)} روی اینترفیس`
        });
    } catch (error) {
        runtime.peerTrafficTests.set(name, { state: 'error', text: 'اجرای تست: ' + error.message });
    }
    const test = runtime.peerTrafficTests.get(name);
    runtime.showRelayToast('تست ترافیک · ' + name, test.text, test.state !== 'ok');
    runtime.updateRelayCardStats();
};

runtime.normalizePingTarget = function normalizePingTarget(raw) {
    const val = String(raw || '').trim();
    if (!val) return '1.1.1.1';
    if (/^[a-zA-Z0-9.-]+$/.test(val)) return val;
    return null;
};

runtime.relayPingAddress = function relayPingAddress(iface) {
    const peer = iface?.peer;
    return ipOnly(peer?.['current-endpoint-address'] || peer?.['endpoint-address'] || '');
};
}

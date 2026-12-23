import { ipOnly } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.testPeerPath = async function testPeerPath(name, srcAddress, customTarget, options = {}) {
    const quiet = Boolean(options && options.quiet);
    const tell = (message, failed) => { if (!quiet) runtime.setStatus(message, failed); };
    if (!runtime.monitoring) {
        tell('اول به روتر متصل شو.', true);
        return;
    }
    if (runtime.peerTests.get(name)?.state === 'running' || runtime.peerTrafficTests.get(name)?.running) {
        tell('تست این نود هنوز تمام نشده.', true);
        return;
    }
    const endpoint = !customTarget;
    const iface = runtime.relayServices.state.installed?.get(name.startsWith('mv-wg-') ? name.slice(6) : name);
    const target = endpoint
        ? (runtime.relayPingAddress(iface) || ipOnly(options && options.endpointAddress))
        : runtime.normalizePingTarget(customTarget);
    if (!target) {
        tell('آدرس مقصد پینگ در دسترس نیست.', true);
        return;
    }
    if (runtime.peerPingTargetBusy(target)) {
        tell('تست دیگری به همین مقصد در حال اجراست. بعد از پایان آن دوباره امتحان کن.', true);
        return;
    }
    const previous = runtime.peerTests.get(name);
    const previousAvg = previous?.avg;
    const pending = { state: 'running', target, endpoint, avg: previousAvg, checkedAt: previous?.checkedAt, text: endpoint ? '' : `در حال فرستادن یک بسته به ${target}…` };
    runtime.peerTests.set(name, pending);
    runtime.paintPeerTest(name);
    const routed = { address: target, count: '1', interface: name };
    if (srcAddress) routed['src-address'] = srcAddress;
    const generation = runtime.clientConnectionGeneration;
    try {
        await runtime.prepareRouterChecks?.();
        if (runtime.clientConnectionGeneration !== generation || runtime.peerTests.get(name) !== pending) return;
        const result = await runtime.apiFetch('/ping', 'POST', routed, 25000);
        if (runtime.peerTests.get(name) !== pending) return;
        const summary = runtime.summarizePing(result);
        if (summary.received > 0) {
            runtime.peerTests.set(name, { state: 'ok', endpoint, previousAvg, checkedAt: Date.now(), avg: summary.avg, text: `مسیر به ${target} باز است · ${summary.received} از ${summary.sent} جواب` + (summary.avg ? ' · ' + summary.avg : '') });
        } else {
            runtime.peerTests.set(name, { state: 'fail', endpoint, previousAvg, checkedAt: Date.now(), text: endpoint ? `رلهٔ ${target} به پینگ پاسخ نداد` : `پینگ ${target} از این تونل پاسخی نگرفت` });
        }
    } catch (err) {
        if (runtime.peerTests.get(name) !== pending) return;
        runtime.peerTests.set(name, { state: 'error', endpoint, previousAvg, checkedAt: Date.now(), text: 'اجرای تست: ' + err.message });
    }
    const test = runtime.peerTests.get(name);
    if (!endpoint) {
        runtime.rememberInterfacePing(name, test);
        runtime.rememberPeerPing(name, test.state === 'error' ? null : test);
    } else if (test.state === 'ok' || test.state === 'fail') {
        runtime.rememberPeerPing(name, test);
    }
    if (!quiet) runtime.showRelayToast('تست پینگ · ' + name, test.text, test.state !== 'ok');
    runtime.paintPeerTest(name);
};
}

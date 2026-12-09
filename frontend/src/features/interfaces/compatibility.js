import { isTrue, assertId } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.disableLegacyRelayFailover = async function disableLegacyRelayFailover() {
    const router = runtime.getBaseUrl();
    const rows = await runtime.apiList('/system/scheduler?.proplist=.id,name,disabled');
    if (!runtime.monitoring || runtime.getBaseUrl() !== router) return;
    const task = rows.find(row => row.name === 'exitflow-relay-failover' && !isTrue(row.disabled));
    if (task) {
        await runtime.apiFetch('/system/scheduler/' + assertId(task['.id']), 'PATCH', { disabled: 'yes' });
    }
};
}

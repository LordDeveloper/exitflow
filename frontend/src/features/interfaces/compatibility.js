import { isTrue, assertId } from '../../shared/router/utilities.js';

export function register(runtime) {
runtime.disableLegacyRelayFailover = async function disableLegacyRelayFailover(session = runtime.interfaceToolSession(null)) {
    const { apiList, apiFetch } = runtime.interfaceRequests(session);
    const router = runtime.getBaseUrl();
    const rows = await apiList('/system/scheduler?.proplist=.id,name,disabled');
    if (!runtime.monitoring || runtime.getBaseUrl() !== router) return;
    const task = rows.find(row => row.name === 'exitflow-relay-failover' && !isTrue(row.disabled));
    if (task) {
        await apiFetch('/system/scheduler/' + assertId(task['.id']), 'PATCH', { disabled: 'yes' });
    }
};
}

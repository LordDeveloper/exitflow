

export function register(runtime) {
runtime.setDefaultModemFromCard = async function setDefaultModemFromCard(modem, connection = runtime.interfaceToolSession(null)) {
    runtime.assertInterfaceSession(connection);
    const router = runtime.getBaseUrl();
    const [[interfaces], policy] = await Promise.all([runtime.readUplinks(connection), runtime.readIfaceModemPolicy(connection)]);
    if (!runtime.monitoring || runtime.getBaseUrl() !== router) throw new Error('اتصال به روتر تغییر کرد.');
    runtime.ifaceModemPolicy = policy;
    const key = runtime.modemKey(modem);
    if (!runtime.modemByKey(runtime.ifaceModems, key)) runtime.ifaceModems = [...runtime.ifaceModems, modem];
    const session = connection;
    const oldPaths = new Map(interfaces.filter(iface => !/^mv-wg-/i.test(iface.name)).map(iface => {
        const { modem } = runtime.resolvedIfaceModem(iface.name);
        const port = iface['listen-port'];
        return [iface.name, { key: modem ? runtime.modemKey(modem) : '',
            port: interfaces.some(item => item !== iface && item['listen-port'] === port) ? '' : port }];
    }));
    await runtime.writeIfaceModemEntry('default', '', key, session);
    runtime.ifaceModemPolicy = await runtime.readIfaceModemPolicy(session);
    await runtime.reconcileIfaceModems(interfaces, {}, session);
    const changes = interfaces.filter(iface => {
        const old = oldPaths.get(iface.name);
        const { modem } = runtime.resolvedIfaceModem(iface.name);
        return old && old.key !== (modem ? runtime.modemKey(modem) : '');
    }).map(iface => ({ iface, portBefore: oldPaths.get(iface.name).port || '' }));
    return runtime.restartAfterModemChanges(changes, session);
};

runtime.changeInterfaceModem = async function changeInterfaceModem(name, choice, session = runtime.interfaceToolSession(null)) {
    runtime.assertInterfaceSession(session);
    const previous = runtime.ifaceModemPolicy.byIface.get(name) || '';
    if (!runtime.monitoring || runtime.interfaceBusy || runtime.relayBusy || runtime.interfacePingAllBusy || runtime.chrDhcpBusy) return;
    const router = runtime.getBaseUrl();
    await runtime.runInterfaceAction(async () => {
        const heading = 'مودم خروجی · ' + name;
        try {
            let key = choice;
            if (choice === runtime.SMART_MODEM_OPTION) {
                const modem = runtime.randomSmartIfaceModem();
                if (!modem) throw new Error('مودمی برای انتخاب هوشمند پیدا نشد.');
                key = runtime.SMART_MODEM_PREFIX + runtime.modemKey(modem);
            } else if (choice && !runtime.modemByKey(runtime.ifaceModems.filter(modem => !modem.disabled), choice)) {
                throw new Error('این مودم الان در دسترس نیست.');
            }
            if (!runtime.monitoring || runtime.getBaseUrl() !== router) return false;
            await runtime.saveIfaceModemChoice(name, key, previous, router, true, session);
            runtime.smartModemChecks.delete(name);
            if (choice === runtime.SMART_MODEM_OPTION) {
                runtime.smartModemChecks.set(name, { next: Date.now() + 8000, tried: new Set() });
            }
            runtime.publishInterfaces();
            runtime.showRelayToast(heading, runtime.ifaceModemNote(name));
            if (runtime.iranBypassRules?.size) await runtime.refreshAll();
        } catch (error) {
            runtime.showRelayToast(heading, error.message, true);
        }
    });
};
}

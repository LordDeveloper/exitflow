import { asList, assertId, isTrue } from '../../shared/router/utilities.js';

const packages = '/system/package';
const deviceMode = '/system/device-mode';
const missing = /no such command|no such directory|no such command or directory/i;
const reconnect = /زمان اتصال|اتصال به روتر برقرار نشد|failed to fetch|network error|connection reset|timed? out|HTTP (502|503|504)/i;
const scheduled = row => {
    const value = String(row.scheduled || '').trim();
    return /^(none|-|0)$/i.test(value) ? '' : value;
};
const enabling = value => /^(?:scheduled for )?(?:enable|install)$|apply.changes.*(?:install|enable)/i.test(value);

export async function prepareSmartDnsContainer(router, action) {
    const { apiList, apiFetch } = router;
    let available = true;
    try {
        await apiList('/container?.proplist=.id');
    } catch (error) {
        if (!missing.test(error.message)) throw error;
        available = false;
    }

    if (!available) {
        const readPackages = () => apiList(packages + '?.proplist=.id,name,version,scheduled,disabled,available');
        let entries = await readPackages();
        let container = entries.find(row => row.name === 'container');
        const installedButRestricted = container?.version && !isTrue(container.available) && !isTrue(container.disabled);
        if (!installedButRestricted) {
            if (action !== 'package') return 'package';
            if (!container) {
                await apiFetch(packages + '/update/check-for-updates', 'POST', {}, 15000);
                for (let attempt = 0; attempt < 8; attempt++) {
                    entries = await readPackages();
                    container = entries.find(row => row.name === 'container');
                    if (container) break;
                    await new Promise(resolve => setTimeout(resolve, 750));
                }
            }
            const installed = entries.find(row => row.name === 'routeros');
            if (!container || !installed?.version) {
                throw new Error('مخزن MikroTik بستهٔ Container را برای نسخه و معماری این CHR ارائه نکرد. نسخهٔ RouterOS و دسترسی روتر به سرور به‌روزرسانی را بررسی کنید.');
            }
            if (container.version && container.version !== installed.version) {
                throw new Error('نسخهٔ بستهٔ Container با نسخهٔ فعلی RouterOS یکسان نیست.');
            }
            if (entries.some(row => row.name !== 'container' && scheduled(row))) {
                throw new Error('تغییر بسته‌های دیگری برای راه‌اندازی مجدد زمان‌بندی شده است. ابتدا تکلیف آن‌ها را در پنل بسته‌ها مشخص کنید.');
            }
            if (scheduled(container) && !enabling(scheduled(container))) {
                throw new Error('بستهٔ Container تغییر زمان‌بندی‌شدهٔ دیگری دارد.');
            }
            if (!scheduled(container)) await apiFetch(packages + '/enable', 'POST', { numbers: assertId(container['.id']) });
            const fresh = await apiList(packages + '?.proplist=.id,name,version,scheduled,disabled,available');
            if (fresh.some(row => row.name !== 'container' && scheduled(row))) {
                throw new Error('تغییر بسته‌های دیگری در صف راه‌اندازی قرار گرفت. نصب متوقف شد.');
            }
            if (!enabling(scheduled(fresh.find(row => row.name === 'container') || {}))) {
                throw new Error('RouterOS نصب بستهٔ Container را تأیید نکرد.');
            }
            try { await apiFetch(packages + '/apply-changes', 'POST', {}, 15000); }
            catch (error) { if (!reconnect.test(error.message)) throw error; }
            return 'package-reboot';
        }
    }

    let mode;
    try {
        [mode] = await apiList(deviceMode);
    } catch (error) {
        if (missing.test(error.message) && available) return 'ready';
        throw error;
    }
    if (!mode || mode.container == null || isTrue(mode.container)) {
        if (available) return 'ready';
        throw new Error('بستهٔ Container نصب است ولی فرمان آن در REST در دسترس نیست. سطح دسترسی حساب RouterOS را بررسی کنید.');
    }
    if (action !== 'device-mode') return 'device-mode';
    const attempts = Number(mode['attempt-count']);
    if (Number.isFinite(attempts) && attempts >= 3) {
        throw new Error('RouterOS سقف تلاش‌های Device Mode را گزارش کرد. ابتدا وضعیت Device Mode را در کنسول دستگاه بررسی کنید.');
    }
    try {
        const response = await apiFetch(deviceMode + '/update', 'POST', { container: 'yes', 'activation-timeout': '10m' }, 15000);
        const text = asList(response).map(row => typeof row === 'string' ? row : (row.message || row.status || '')).join(' ');
        if (/cancel(?:ed|led)|refused|denied|failure/i.test(text)) throw new Error(text);
    } catch (error) {
        if (!reconnect.test(error.message)) throw error;
    }
    return 'cold-reboot';
}

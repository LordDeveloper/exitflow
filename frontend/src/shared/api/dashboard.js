

export function register(runtime) {
runtime.localDashboard = async function localDashboard(path, data) {
    const response = await fetch('/dashboard/' + path, data === undefined ? {} : {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(data)
    }).catch(error => {
        if (!(error instanceof TypeError)) throw error;
        throw new Error('ارتباط با سرویس محلی ExitFlow برقرار نشد. اتصال برنامه را بررسی کنید و دوباره تلاش کنید.', { cause: error });
    });
    const result = await response.json().catch(error => {
        if (!(error instanceof SyntaxError)) throw error;
        throw new Error(`سرویس محلی ExitFlow پاسخ معتبری نداد (HTTP ${response.status}).`, { cause: error });
    });
    if (!response.ok) throw new Error(result.error || 'خطا در سرور محلی');
    return result;
};
}

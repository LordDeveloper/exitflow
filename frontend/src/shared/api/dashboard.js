

export function register(runtime) {
runtime.localDashboard = async function localDashboard(path, data) {
    const response = await fetch('/dashboard/' + path, data === undefined ? {} : {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(data)
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'خطا در سرور محلی');
    return result;
};
}

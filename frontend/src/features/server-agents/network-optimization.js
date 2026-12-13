export function networkOptimization(values) {
    const mss = values.mss_value ?? '1240';
    if (!/^\d+$/.test(String(mss)) || Number(mss) < 536 || Number(mss) > 65495) {
        throw new Error('مقدار TCP MSS باید یک عدد صحیح بین 536 و 65495 باشد.');
    }
    return { mss_enabled: values.mss_enabled === 'true', mss_value: Number(mss),
        block_quic: values.block_quic === 'true' };
}

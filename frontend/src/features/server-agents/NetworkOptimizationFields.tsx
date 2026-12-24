import { useRef, useState } from 'react';

export interface NetworkOptimizationSettings {
  mss_enabled?: boolean;
  mss_value?: number;
  block_quic?: boolean;
}

export function NetworkOptimizationFields({ settings = {}, disabled = false }: {
  settings?: NetworkOptimizationSettings; disabled?: boolean;
}) {
  const [mssEnabled, setMssEnabled] = useState(settings.mss_enabled ?? false);
  const [mssValue, setMssValue] = useState(String(settings.mss_value ?? 1240));
  const validMss = useRef(mssValue);
  const [blockQuic, setBlockQuic] = useState(settings.block_quic ?? false);
  return <fieldset className="tunnel-addresses tunnel-wide" disabled={disabled}>
    <legend>مسیر ترافیک WireGuard</legend>
    <div className="tunnel-fields">
    <input type="hidden" name="mss_enabled" value={String(mssEnabled)} />
    <label className="switch"><input type="checkbox" checked={mssEnabled}
      onChange={event => {
        if (!event.target.checked) setMssValue(validMss.current);
        setMssEnabled(event.target.checked);
      }} /><span className="switch-ui" aria-hidden="true" /><span>محدودکردن TCP MSS</span></label>
    <label>مقدار TCP MSS<input name="mss_value" dir="ltr" type="number" min={536} max={65495}
      step={1} required disabled={!mssEnabled} value={mssValue} onChange={event => {
        const value = event.target.value;
        if (/^\d+$/.test(value) && Number(value) >= 536 && Number(value) <= 65495) validMss.current = value;
        setMssValue(value);
      }} /></label>
    {!mssEnabled && <input type="hidden" name="mss_value" value={mssValue} />}
    <input type="hidden" name="block_quic" value={String(blockQuic)} />
    <label className="switch"><input type="checkbox" checked={blockQuic}
      onChange={event => setBlockQuic(event.target.checked)} /><span className="switch-ui" aria-hidden="true" /><span>مسدودکردن QUIC (UDP 443)</span></label>
    </div>
  </fieldset>;
}

export function HostTcpOptimizationFields({ bbr, mtuProbing, disabled }: {
  bbr: boolean; mtuProbing: number; disabled: boolean;
}) {
  const [enabled, setEnabled] = useState(bbr);
  return <fieldset className="tunnel-addresses tunnel-wide" disabled={disabled}>
    <legend>TCP سرور</legend>
    <div className="tunnel-fields">
      <input type="hidden" name="tcp_bbr" value={String(enabled)} />
      <label className="switch"><input type="checkbox" checked={enabled}
        onChange={event => setEnabled(event.target.checked)} /><span className="switch-ui" aria-hidden="true" /><span>فعال‌کردن BBR</span></label>
      <label>کشف MTU برای TCP<select name="tcp_mtu_probing" defaultValue={String(mtuProbing)}>
        <option value="0">خاموش</option>
        <option value="1">هنگام تشخیص مشکل مسیر</option>
        <option value="2">همیشه فعال</option>
      </select></label>
    </div>
    <p className="muted">این تنظیمات روی اتصال‌های TCP خود سرور اثر دارند. برای تمام نودهای این سرور مشترک‌اند.</p>
  </fieldset>;
}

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
    <legend>بهینه‌سازی شبکه</legend>
    <input type="hidden" name="mss_enabled" value={String(mssEnabled)} />
    <label className="tunnel-check"><input type="checkbox" checked={mssEnabled}
      onChange={event => {
        if (!event.target.checked) setMssValue(validMss.current);
        setMssEnabled(event.target.checked);
      }} />فعال‌سازی بهینه‌سازی TCP MSS</label>
    <label>مقدار TCP MSS<input name="mss_value" dir="ltr" type="number" min={536} max={65495}
      step={1} required disabled={!mssEnabled} value={mssValue} onChange={event => {
        const value = event.target.value;
        if (/^\d+$/.test(value) && Number(value) >= 536 && Number(value) <= 65495) validMss.current = value;
        setMssValue(value);
      }} /></label>
    {!mssEnabled && <input type="hidden" name="mss_value" value={mssValue} />}
    <input type="hidden" name="block_quic" value={String(blockQuic)} />
    <label className="tunnel-check"><input type="checkbox" checked={blockQuic}
      onChange={event => setBlockQuic(event.target.checked)} />مسدودسازی QUIC (UDP پورت 443)</label>
  </fieldset>;
}

import { useRef, useState } from 'react';
import { DialogPicker } from './DialogPicker';

export interface NetworkOptimizationSettings {
  mss_enabled?: boolean;
  mss_value?: number;
  block_quic?: boolean;
  optimization_profile?: Profile | null;
}

const profiles = {
  balanced: { label: 'متعادل', mss: 1240 },
  xbox: { label: 'Xbox و بازی آنلاین', mss: 1240 },
  speed: { label: 'تست سرعت مستقیم', mss: null },
  lowMtu: { label: 'مسیر با MTU پایین', mss: 1200 },
} as const;

type Profile = keyof typeof profiles | 'custom';
const profileOptions = [
  ...Object.entries(profiles).map(([value, { label }]) => ({ value, label })),
  { value: 'custom', label: 'سفارشی' },
];

export function optimizationProfileLabel(value: NetworkOptimizationSettings['optimization_profile']) {
  return profileOptions.find(option => option.value === value)?.label ?? 'ثبت نشده';
}

export function NetworkOptimizationFields({ settings = {}, disabled = false, showProfiles = false }: {
  settings?: NetworkOptimizationSettings; disabled?: boolean; showProfiles?: boolean;
}) {
  const [mssEnabled, setMssEnabled] = useState(settings.mss_enabled ?? false);
  const [mssValue, setMssValue] = useState(String(settings.mss_value ?? 1240));
  const validMss = useRef(mssValue);
  const [blockQuic, setBlockQuic] = useState(settings.block_quic ?? false);
  const [profile, setProfile] = useState<Profile>(settings.optimization_profile ?? 'custom');
  const [profileEdited, setProfileEdited] = useState(false);
  function selectProfile(selected: Profile) {
    setProfileEdited(true);
    setProfile(selected);
    if (selected === 'custom') return;
    const { mss } = profiles[selected];
    if (mss !== null) validMss.current = String(mss);
    setMssValue(validMss.current);
    setMssEnabled(mss !== null);
    setBlockQuic(false);
  }

  return <fieldset className="tunnel-addresses tunnel-wide" disabled={disabled}>
    <legend>مسیر ترافیک WireGuard</legend>
    <div className="tunnel-fields">
    {showProfiles && <div className="tunnel-wide">
      <span>پروفایل بهینه‌سازی</span>
      <DialogPicker label="پروفایل بهینه‌سازی" options={profileOptions} value={profile} disabled={disabled}
        name={profileEdited ? 'optimization_profile' : undefined} onChange={value => selectProfile(value as Profile)} />
    </div>}
    <input type="hidden" name="mss_enabled" value={String(mssEnabled)} />
    <label className="switch"><input type="checkbox" checked={mssEnabled}
      onChange={event => {
        selectProfile('custom');
        if (!event.target.checked) setMssValue(validMss.current);
        setMssEnabled(event.target.checked);
      }} /><span className="switch-ui" aria-hidden="true" /><span>محدودکردن TCP MSS</span></label>
    <label>مقدار TCP MSS<input name="mss_value" dir="ltr" type="number" min={536} max={65495}
      step={1} required disabled={!mssEnabled} value={mssValue} onChange={event => {
        selectProfile('custom');
        const value = event.target.value;
        if (/^\d+$/.test(value) && Number(value) >= 536 && Number(value) <= 65495) validMss.current = value;
        setMssValue(value);
      }} /></label>
    {!mssEnabled && <input type="hidden" name="mss_value" value={mssValue} />}
    <input type="hidden" name="block_quic" value={String(blockQuic)} />
    <label className="switch"><input type="checkbox" checked={blockQuic}
      onChange={event => { selectProfile('custom'); setBlockQuic(event.target.checked); }} /><span className="switch-ui" aria-hidden="true" /><span>مسدودکردن QUIC (UDP 443)</span></label>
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

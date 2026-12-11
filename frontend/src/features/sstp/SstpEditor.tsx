import { Icon } from '../../shared/Icon';
import { useEffect, useRef, useState, type FormEvent, type InputHTMLAttributes } from 'react';
import type { PathChoice, SstpEditorData } from './types';

export function preferredPath(choices: PathChoice[], uplink = '') {
  const matching = choices.filter((row) => !uplink || row.uplink === uplink);
  const distance = Math.min(...matching.map((row) => row.distance));
  const unique = new Map(matching.filter((row) => row.distance === distance).map((row) => [row.uplink + '%' + row.gateway, row]));
  return unique.size === 1 ? [...unique.values()][0] : null;
}

export function SstpEditor({ data, busy, status, close, save }: {
  data: SstpEditorData; busy: boolean; status: string; close: () => void;
  save: (data: FormData) => Promise<void>;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [values, setValues] = useState(data.values);
  const [advanced, setAdvanced] = useState(false);
  const [pathHint, setPathHint] = useState('مسیر ذخیره‌شدهٔ این اتصال؛ با تغییر پورت، دروازه دوباره تشخیص داده می‌شود.');
  useEffect(() => { dialog.current?.showModal(); }, []);
  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const submitted = new FormData(form);
    void save(submitted).finally(() => {
      (form.elements.namedItem('password') as HTMLInputElement).value = '';
      submitted.delete('password');
    });
  }
  const text = (name: string, label: string, props: InputHTMLAttributes<HTMLInputElement> = {}) => <label>{label}<input name={name} value={String(values[name] ?? '')} onChange={(event) => setValues({ ...values, [name]: event.currentTarget.value })} {...props} /></label>;
  const check = (name: string, label: string, disabled = false) => <label className="sstp-check sstp-wide"><input type="checkbox" name={name} checked={Boolean(values[name])} disabled={disabled} onChange={(event) => setValues({ ...values, [name]: event.currentTarget.checked })} />{label}</label>;
  return <dialog ref={dialog} id="sstpEditor" aria-labelledby="sstpEditorTitle" aria-describedby="sstpEditorHint" onCancel={close}>
    <form id="sstpForm" onSubmit={submit} onInvalid={(event) => {
      const details = (event.target as HTMLElement).closest('details');
      if (details) setAdvanced(true);
    }}>
      <header><h2 id="sstpEditorTitle">{data.id ? 'ویرایش اتصال SSTP' : 'اتصال جدید SSTP'}</h2><p id="sstpEditorHint" className="muted">تنظیمات اتصال ذخیره‌شده روی روتر را ویرایش کنید.</p></header>
      <div className="sstp-body"><div className="sstp-fields">
        {text('endpoint', 'آدرس سرور', { required: true, dir: 'ltr', placeholder: 'vpn.example.com', autoComplete: 'off', spellCheck: false })}
        {text('user', 'نام کاربری', { required: true, maxLength: 128, dir: 'ltr', autoComplete: 'off', spellCheck: false })}
        <label>رمز عبور<input name="password" type="password" autoComplete="new-password" maxLength={256} required={!data.id} /><small>{data.id ? 'برای حفظ رمز فعلی، این فیلد را خالی بگذارید.' : 'رمز حساب SSTP روی سرور را وارد کنید.'}</small></label>
        {text('alias', 'نام نمایشی (اختیاری)', { maxLength: 60 })}
        <label>مسیر اینترنت مستقیم<select name="uplink" required value={String(values.uplink ?? '')} onChange={(event) => {
          const uplink = event.currentTarget.value;
          const path = preferredPath(data.choices, uplink);
          setValues({ ...values, uplink, gateway: path?.gateway || '' });
          setPathHint(path ? 'از مسیر فعال اینترنت روتر تشخیص داده شد؛ در صورت نیاز قابل تغییر است.' : 'مسیر مستقیم یکتا تشخیص داده نشد. پورت اینترنت و آدرس مودم همان پورت را مشخص کنید.');
        }}><option value="">انتخاب خروجی</option>{data.uplinks.map((name) => <option key={name}>{name}</option>)}</select><small>پورتی که روتر از طریق آن به مودم یا اینترنت وصل است.</small></label>
        <label className="sstp-wide">آدرس مودم یا دروازهٔ اینترنت<input name="gateway" required dir="ltr" placeholder="192.168.1.1" value={String(values.gateway ?? '')} onChange={(event) => setValues({ ...values, gateway: event.currentTarget.value })} /><small role="status">{pathHint}</small></label>
      </div>
      <details open={advanced} onToggle={(event) => setAdvanced(event.currentTarget.open)}><summary>تنظیمات پیشرفته و امنیت<Icon name="chevron" size={15} className="summary-chevron" /></summary><p className="muted">مقادیر اتصال و مسیر مستقیم روتر را در صورت نیاز تغییر دهید.</p><div className="sstp-fields">
        {text('name', 'نام اینترفیس', { required: true, pattern: '[A-Za-z0-9._\\-]{1,30}', dir: 'ltr', readOnly: Boolean(data.id) })}
        {text('port', 'پورت TCP', { required: true, type: 'number', min: 1, max: 65535 })}
        <label>احراز هویت<select name="auth" value={String(values.auth ?? 'mschap2')} onChange={(event) => setValues({ ...values, auth: event.currentTarget.value })}>{['mschap2', 'chap', 'pap', 'mschap1'].map((name) => <option key={name} value={name}>{name.toUpperCase()}</option>)}</select></label>
        <label>گواهی CA مورد اعتماد روتر<select name="ca" value={String(values.ca ?? '')} onChange={(event) => setValues({ ...values, ca: event.currentTarget.value })}><option value="">مخزن اعتماد RouterOS</option>{data.cas.map((name) => <option key={name}>{name}</option>)}</select><small>برای گواهی اختصاصی، ابتدا CA سرویس‌دهنده را در روتر وارد و Trusted کنید.</small></label>
        {text('mtu', 'حداکثر MTU', { required: true, type: 'number', min: 1280, max: 1500 })}
        {text('mru', 'حداکثر MRU', { required: true, type: 'number', min: 1280, max: 1500 })}
        {text('keepalive', 'Keepalive (s)', { required: true, type: 'number', min: 5, max: 3600 })}
        {text('dns', 'DNS عمومی IPv4', { required: true, dir: 'ltr' })}
        {text('lan', 'شبکه‌های مدیریتی اضافی (اختیاری، CIDR)', { maxLength: 120, dir: 'ltr', placeholder: '192.168.50.0/24' })}
        {text('notes', 'یادداشت (اختیاری)', { maxLength: 100 })}
        {check('verify', ' بررسی گواهی و نشانی سرور (پیشنهادی)')}
        {check('sni', ' ارسال SNI (نیازمند پشتیبانی روتر و سرور)', !data.sni)}
        {check('fallback', ' استفاده از اینترنت مستقیم هنگام قطع تونل')}
        <small className="sstp-wide">این گزینه به‌صورت پیش‌فرض خاموش است تا با قطع تونل، ترافیک دستگاه‌ها از اینترنت مستقیم خارج نشود.</small>
      </div></details></div>
      <footer><p id="sstpEditorStatus" role="status">{status}</p><div className="sstp-actions"><button type="submit" className="success compact" disabled={busy}>{data.id ? 'ذخیره تغییرات' : 'ساخت و اتصال'}</button><button type="button" className="compact" onClick={close}>بستن</button></div></footer>
    </form>
  </dialog>;
}

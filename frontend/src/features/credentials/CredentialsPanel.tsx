import { useEffect, useRef, useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import type { Credential, CredentialAction } from './types';

const queryKey = ['mullvad-credentials'];
const editHint = 'اگر PrivateKey را خالی بگذارید، همان کلید ذخیره‌شده نگه داشته می‌شود.';

function bridge() {
  if (!window.exitflowCredentials) throw new Error('ارتباط با بخش کلیدها آماده نیست.');
  return window.exitflowCredentials;
}

export function CredentialsPanel() {
  const client = useQueryClient();
  const query = useQuery({ queryKey, queryFn: () => bridge().load(), retry: false });
  const [editing, setEditing] = useState<Credential | null>(null);
  const [name, setName] = useState('');
  const [status, setStatus] = useState('');
  const [busy, setBusy] = useState(false);
  const raw = useRef<HTMLTextAreaElement>(null);
  const locked = useRef(false);
  const mounted = useRef(true);
  // Mutation variables and cached results never contain a private key.
  const pending = useRef<CredentialAction | null>(null);
  const mutation = useMutation({
    mutationFn: async () => {
      if (!pending.current) throw new Error('عملیات کلید مشخص نیست.');
      return bridge().save(pending.current);
    },
    gcTime: 0,
    retry: false,
  });

  useEffect(() => {
    mounted.current = true;
    const refresh = () => { void client.invalidateQueries({ queryKey }); };
    window.addEventListener('exitflow:credentials-refresh', refresh);
    return () => {
      mounted.current = false;
      pending.current = null;
      window.removeEventListener('exitflow:credentials-refresh', refresh);
    };
  }, [client]);

  useEffect(() => {
    if (query.data) window.dispatchEvent(new CustomEvent('exitflow:credentials-count', {
      detail: { count: query.data.credentials.length },
    }));
  }, [query.data]);

  function reset() {
    setEditing(null);
    setName('');
    if (raw.current) raw.current.value = '';
    setStatus('');
  }

  function edit(item: Credential) {
    if (locked.current) return;
    setEditing(item);
    setName(item.name || '');
    if (raw.current) {
      raw.current.value = [
        '[Interface]', '# Device: ' + (item.name || 'Mullvad'),
        'PrivateKey = ', 'Address = ' + item.address,
        item.dns ? 'DNS = ' + item.dns : null,
      ].filter((line) => line !== null).join('\n');
      raw.current.focus();
    }
    setStatus(editHint);
  }

  async function save(action: CredentialAction) {
    if (locked.current) return;
    locked.current = true;
    setBusy(true);
    try {
      if (action.action !== 'create') {
        const latest = await bridge().load();
        client.setQueryData(queryKey, latest);
        if (!mounted.current) return;
        if (!latest.credentials.some((item) => item.id === action.id)) {
          throw new Error('این کلید دیگر وجود ندارد. فهرست را دوباره بررسی کنید.');
        }
        const used = latest.usage[String(action.id)] || 0;
        if (action.action === 'delete' && used > 0) {
          setStatus('این کلید در حال استفاده است و قابل حذف نیست.');
          return;
        }
        if (action.action === 'delete' || used > 0) {
          const message = action.action === 'delete' ? 'این کلید Mullvad حذف شود؟'
            : `این کلید روی ${used} نود استفاده می‌شود. تغییرات روی نودهای متصل اعمال شود؟`;
          if (!await bridge().confirm(message, action.action === 'delete')) return;
          if (!mounted.current) return;
        }
      }
      pending.current = action;
      const result = await mutation.mutateAsync();
      if (!mounted.current) return;
      reset();
      setStatus(action.action === 'delete' ? 'کلید حذف شد.'
        : action.action === 'create' ? 'کلید جدید اضافه شد.'
        : result.failures.length ? `ذخیره شد؛ اعمال روی روتر ناقص بود: ${result.failures.join('، ')}`
        : result.updated ? `ذخیره شد و روی ${result.updated} نود اعمال شد.` : 'کلید ذخیره شد.');
    } catch (error) {
      if (mounted.current) {
        let message = error instanceof Error ? error.message : 'ذخیرهٔ کلید انجام نشد.';
        const secret = action.action !== 'delete' ? /^[ \t]*PrivateKey[ \t]*=[ \t]*(\S+)/im.exec(action.raw)?.[1] : undefined;
        if (secret) message = message.split(secret).join('[redacted]');
        setStatus(message);
      }
    } finally {
      pending.current = null;
      mutation.reset();
      await client.invalidateQueries({ queryKey });
      locked.current = false;
      if (mounted.current) setBusy(false);
    }
  }

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const fields = { raw: raw.current?.value ?? '', name: name.trim() || undefined };
    void save(editing ? { action: 'update', id: editing.id, ...fields } : { action: 'create', ...fields });
  }

  const snapshot = query.data;
  const list = snapshot?.credentials ?? [];
  const limit = snapshot?.peerLimit ?? 25;

  return (
    <section className="card credentials-board" aria-busy={busy || query.isFetching}>
      <div className="header-flex">
        <div>
          <h2>کلیدهای Mullvad</h2>
          <p className="muted" style={{ margin: '4px 0 0' }}>هر کلید تا {limit} peer را پشتیبانی می‌کند. موقع ساخت نود، یکی از کلیدهای آزاد به‌صورت تصادفی انتخاب می‌شود.</p>
        </div>
        <span className="relay-board-count">{list.length} کلید</span>
      </div>
      <form className="credential-form" onSubmit={submit} autoComplete="off">
        <label htmlFor="credentialName">نام کلید
          <input id="credentialName" dir="auto" placeholder="Fancy Bobcat" maxLength={80} value={name} onChange={(event) => setName(event.target.value)} disabled={busy} />
        </label>
        <label htmlFor="credentialRaw">کانفیگ [Interface]
          <textarea id="credentialRaw" ref={raw} dir="ltr" rows={8} required disabled={busy} spellCheck={false} autoComplete="off" placeholder={'[Interface]\n# Device: Fancy Bobcat\nPrivateKey = ...\nAddress = 10.x.x.x/32,...\nDNS = 10.64.0.1'} />
        </label>
        <div className="credential-form-actions">
          <button type="submit" disabled={busy}>{editing ? 'ذخیرهٔ تغییرات' : 'افزودن کلید'}</button>
          {editing && <button type="button" className="ghost" disabled={busy} onClick={reset}>انصراف از ویرایش</button>}
          <button type="button" className="ghost" disabled={busy || query.isFetching} onClick={() => { void query.refetch(); }}>بروزرسانی</button>
        </div>
        <p role="status">{status || (query.isPending ? 'در حال خواندن کلیدها…' : list.length ? `${list.length} کلید آماده است.` : '')}</p>
        {query.error && <p role="alert">{query.error.message}</p>}
      </form>
      <div id="credentialCards" className="credential-cards" data-empty={list.length ? undefined : 'هنوز کلیدی ذخیره نشده است.'}>
        {list.map((item) => {
          const used = snapshot?.usage[String(item.id)] || 0;
          const full = used >= limit;
          return (
            <section key={item.id} className="relay-city credential-card" data-presence={full ? 'off' : 'on'}>
              <header className="relay-city-header">
                <h3 title={item.name || `کلید #${item.id}`}>{item.name || `کلید #${item.id}`}</h3>
                <span className="relay-state" title={`${used} peer متصل از سقف ${limit}`}>{used} / {limit}</span>
              </header>
              <div className="relay-peer" data-presence={full ? 'off' : 'on'}>
                <span className="relay-meta relay-endpoint" dir="ltr">{item.address}</span>
                <div className="relay-metrics">
                  <div><span>Peerها</span><strong dir="ltr">{used} / {limit}</strong></div>
                  <div><span>ظرفیت</span><strong>{full ? 'پر' : `${limit - used} آزاد`}</strong></div>
                  <div className="relay-metric-wide"><span>DNS</span><strong dir="ltr">{item.dns || '—'}</strong></div>
                </div>
                <footer className="relay-actions">
                  <button type="button" className="info" disabled={busy} onClick={() => edit(item)}>ویرایش</button>
                  <button type="button" className="danger" disabled={busy || used > 0} title={used > 0 ? 'این کلید در حال استفاده است و قابل حذف نیست.' : 'حذف'} onClick={() => { void save({ action: 'delete', id: item.id }); }}>حذف</button>
                </footer>
              </div>
            </section>
          );
        })}
      </div>
    </section>
  );
}

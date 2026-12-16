import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import type { ClientTrafficRow } from './types';

function endpoint(address: unknown, port: unknown) {
  return String(address || '—') + (port ? ':' + port : '');
}

export function ClientTrafficDialog({ ip, name, close }: { ip: string; name: string; close: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [lines, setLines] = useState<{ id: number; at: string; row: ClientTrafficRow }[]>([]);
  const [limit, setLimit] = useState(100);
  const [status, setStatus] = useState('در حال دریافت اتصال‌ها…');

  useEffect(() => {
    if (!dialog.current?.open) dialog.current?.showModal();
    const read = window.exitflowClients?.startTraffic?.(ip);
    if (!read) {
      setStatus('اتصال به روتر در دسترس نیست.');
      return;
    }
    const previous = new Map<string, string>();
    let timer: ReturnType<typeof setTimeout>;
    let closed = false;
    let id = 0;
    async function poll() {
      try {
        const rows = await read!();
        if (closed) return;
        const seen = new Set<string>();
        const batch: typeof lines = [];
        const at = new Date().toLocaleTimeString('en-GB');
        for (const row of rows) {
          const key = String(row['.id'] || JSON.stringify([row.protocol, row['src-address'], row['src-port'], row['dst-address'], row['dst-port']]));
          const signature = JSON.stringify(row);
          seen.add(key);
          if (previous.get(key) === signature) continue;
          previous.set(key, signature);
          batch.push({ id: ++id, at, row });
        }
        for (const key of previous.keys()) if (!seen.has(key)) previous.delete(key);
        if (batch.length) setLines(old => [...batch.reverse(), ...old].slice(0, 500));
        setStatus(rows.length ? 'اتصال‌های ثبت‌شده: ' + rows.length : 'اتصال فعالی ثبت نشده است.');
      } catch (error) {
        if (!closed) setStatus(error instanceof Error ? error.message : String(error));
        return;
      }
      timer = setTimeout(poll, 2000);
    }
    void poll();
    return () => { closed = true; clearTimeout(timer); };
  }, [ip]);

  return createPortal(<dialog ref={dialog} onCancel={close} aria-labelledby="client-traffic-title" style={{ width: 'min(900px, 94vw)' }}>
    <header><h2 id="client-traffic-title">ترافیک زنده · {name}</h2><bdi>{ip}</bdi></header>
    <label>تعداد ردیف‌ها <select dir="ltr" value={limit} onChange={event => setLimit(Number(event.currentTarget.value))}>
      {[25, 50, 100, 250, 500].map(count => <option key={count} value={count}>{count}</option>)}
    </select></label>
    <p role="status">{status}</p>
    <div className="table-wrap" style={{ maxHeight: '55vh', overflow: 'auto' }}>
      <table className="mtr-table">
        <thead><tr>{['زمان', 'مبدأ', 'مقصد', 'پروتکل', 'وضعیت', 'ارسال / دریافت (بایت)'].map(title => <th key={title}>{title}</th>)}</tr></thead>
        <tbody>{lines.slice(0, limit).map(({ id, at, row }) => <tr key={id} style={row.gameKind === 'fc' ? { background: 'var(--success-bg, #16352a)' } : undefined}>
          <td>{at}</td><td dir="ltr">{endpoint(row['src-address'], row['src-port'])}</td><td dir="ltr">{endpoint(row['dst-address'], row['dst-port'])}
            {row.gameKind && <span title={row.gameKind === 'fc' ? 'EA Sports FC' : 'سرور بازی'}> ★</span>}</td>
          <td>{row.protocol || '—'}</td><td>{row['tcp-state'] || (String(row['seen-reply']) === 'true' || row['seen-reply'] === 'yes' ? 'پاسخ ثبت شد' : '—')}</td>
          <td dir="ltr">{row['orig-bytes'] ?? '—'} / {row['repl-bytes'] ?? '—'}</td>
        </tr>)}</tbody>
      </table>
    </div>
    <footer><button type="button" onClick={close}>بستن</button></footer>
  </dialog>, document.body);
}

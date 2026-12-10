import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { PeerFields, readValues } from './PeerFields';
import { InterfaceIcon } from './InterfaceIcon';
import type { InterfaceDraft, PeerDraft, RouterRow } from './types';

export function InterfaceDialogs({ draft = null, peers = null, heading, close }: { draft?: InterfaceDraft | null; peers?: PeerDraft | null; heading?: string; close(): void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [mode, setMode] = useState<'manual' | 'file'>('manual');
  const [editing, setEditing] = useState<RouterRow | null | undefined>(undefined);
  const [rows, setRows] = useState<PeerDraft | null>(peers);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState('');
  const lock = useRef(false);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    setMode('manual'); setEditing(undefined); setRows(peers); setStatus('');
    dialog.current?.showModal();
    return () => { alive.current = false; window.exitflowInterfaces.release((draft || peers)!.token); };
  }, [draft, peers]);
  async function run(action: () => Promise<void>, finish = false) {
    if (lock.current) return;
    lock.current = true; setBusy(true); setStatus('در حال ذخیره روی روتر…');
    try { await action(); if (alive.current) { if (finish) close(); else setStatus('تغییرات ذخیره شد.'); } }
    catch (error) { if (alive.current) setStatus(error instanceof Error ? error.message : String(error)); }
    finally { lock.current = false; if (alive.current) setBusy(false); }
  }
  return createPortal(<dialog ref={dialog} id={draft ? 'interfaceEditor' : 'wireguardPeerManager'} className={draft ? undefined : 'interface-tool-dialog'} aria-labelledby="interfacesDialogTitle" onCancel={(event) => { event.preventDefault(); if (!busy) close(); }}>
    <form id={draft ? 'interfaceEditForm' : undefined} autoComplete="off" onSubmit={(event) => {
      event.preventDefault(); const form = event.currentTarget;
      if (draft) {
        const values = readValues(form);
        const file = (form.elements.namedItem('config') as HTMLInputElement | null)?.files?.[0];
        void run(() => window.exitflowInterfaces.save({ token: draft.token, name: String(values.name || '').trim(), mode, file, values,
          peers: draft.peers.map((peer, index) => ({ id: peer['.id'], values: readValues(form, `peer-${index}-`) })) }), true);
      } else if (rows && editing !== undefined) {
        const values = readValues(form);
        void run(async () => { const next = await window.exitflowInterfaces.savePeer(rows.token, editing?.['.id'], values); if (alive.current) { setRows(next); setEditing(undefined); } });
      }
    }}>
      <header className={!draft ? 'peer-manager-header' : undefined}><div><h2 id="interfacesDialogTitle">{draft ? draft.target ? 'ویرایش اینترفیس' : 'ایجاد اینترفیس جدید WireGuard' : `${heading || 'مدیریت peerهای ' + rows?.name}`}</h2>{!draft && <p>peerهای متصل را بررسی کنید یا یک peer دستی بسازید. برای اتصال به سرور، هر IP خروجی یک peer مستقل دارد.</p>}</div>{!draft && <span className="peer-count-badge" aria-label={`${rows?.peers.length || 0} peer`}>{rows?.peers.length || 0}</span>}</header>
      <div className="interface-edit-body">
        {draft ? <>
          <div className="interface-fields interface-edit-general">
            <label>نام اینترفیس<input name="name" defaultValue={draft.name} dir="ltr" maxLength={63} required autoFocus disabled={busy} /></label>
            {draft.target && <label>روش ویرایش<select value={mode} disabled={busy} onChange={(event) => { setMode(event.target.value as 'manual' | 'file'); setStatus(''); }}><option value="manual">ویرایش دستی</option><option value="file">جایگزینی کانفیگ از فایل</option></select></label>}
          </div>
          <fieldset hidden={mode !== 'file'} disabled={busy || mode !== 'file'}><legend>فایل WireGuard</legend><input name="config" type="file" accept=".conf,.ini,text/plain" required /><small>یک فایل کانفیگ حداکثر ۶۴ کیلوبایتی انتخاب کنید.</small></fieldset>
          <fieldset id="interfaceEditManualFields" hidden={mode !== 'manual'} disabled={busy || mode !== 'manual'}>
            <fieldset><legend>تنظیمات اینترفیس</legend><div className="interface-fields">
              <label dir="ltr">MTU<input name="mtu" type="number" min="68" max="65535" required defaultValue={draft.mtu} /></label>
              <label dir="ltr">Listen port<input name="listen-port" type="number" min="1" max="65535" required={Boolean(draft.target)} defaultValue={draft.port} /></label>
              <label className="interface-wide">Private key<input name="private-key" type="password" dir="ltr" autoComplete="new-password" disabled={draft.peers.some(peer => peer.comment?.startsWith('ExitFlow peer ')) || Boolean(draft.target?.comment?.includes('"serverExit"'))} /><small>{draft.target ? 'برای حفظ کلید فعلی، فیلد را خالی بگذارید.' : 'با خالی گذاشتن فیلد، روتر کلید را می‌سازد.'}</small></label>
              <label className="interface-wide">آدرس‌های IPv4 و IPv6<textarea name="addresses" dir="ltr" rows={2} defaultValue={draft.addresses} /><small>هر آدرس را با پیشوند در یک خط وارد کنید.</small></label>
              <label className="interface-checkbox"><input name="interface-disabled" type="checkbox" defaultChecked={draft.disabled} /> اینترفیس غیرفعال</label>
            </div></fieldset>
            <div id="interfacePeerEditors">{draft.peers.map((peer, index) => <fieldset key={peer['.id']}><legend>پیر {index + 1}</legend>{peer.comment?.match(/ SNAT ([0-9.]+)/)?.[1] && <p>آی‌پی خروجی این peer: {peer.comment.match(/ SNAT ([0-9.]+)/)?.[1]}</p>}<PeerFields peer={peer} prefix={`peer-${index}-`} managed={peer.comment?.startsWith('ExitFlow peer ')} /></fieldset>)}</div>
          </fieldset>
        </> : <>
           <div id="wireguardPeerList" className="wireguard-peer-list">{rows?.peers.length ? rows.peers.map((peer, index) => { const outputIp = peer.comment?.match(/ SNAT ([0-9.]+)/)?.[1]; const alias = peer.comment?.match(/"label"\s*:\s*"([^"]+)/)?.[1] || `Peer ${index + 1}`; return <article key={peer['.id']} className="wireguard-managed-peer"><div className="wireguard-peer-main"><div className="wireguard-peer-title"><strong>{alias}</strong>{outputIp && <span className="peer-output-ip" dir="ltr">IP پیکربندی‌شده {outputIp}</span>}</div><code>{peer.interface}</code><span dir="ltr">{peer['allowed-address'] || 'بدون Allowed IPs'}</span><span dir="ltr">Endpoint: {peer['endpoint-address'] || '—'}:{peer['endpoint-port'] || '—'} · Keepalive: {peer.keepaliveSeconds || '0'}s</span></div><div className="wireguard-peer-actions"><button type="button" className="relay-icon" title="Default Mullvad egress" aria-label={`Default Mullvad egress ${alias}`} disabled={busy} onClick={() => { void run(() => window.exitflowInterfaces.peerAction(rows.token, 'route', peer.interface)); }}><InterfaceIcon name="route" /></button><button type="button" className="relay-icon" title="Ping" aria-label={`Ping ${alias}`} disabled={busy} onClick={() => { void run(() => window.exitflowInterfaces.peerAction(rows.token, 'ping', peer.interface)); }}><InterfaceIcon name="ping" /></button><button type="button" className="relay-icon" title="Public IP" aria-label={`Public IP ${alias}`} disabled={busy} onClick={() => { void run(() => window.exitflowInterfaces.peerAction(rows.token, 'publicIp', peer.interface)); }}><InterfaceIcon name="publicIp" /></button><button type="button" className="relay-icon" title="Traffic" aria-label={`Traffic ${alias}`} disabled={busy} onClick={() => { void run(() => window.exitflowInterfaces.peerAction(rows.token, 'traffic', peer.interface)); }}><InterfaceIcon name="traffic" /></button><button type="button" disabled={busy} onClick={() => { setEditing(peer); setStatus(''); }}>ویرایش</button><button type="button" className="danger compact" disabled={busy || !peer['.id']} onClick={() => { const id = peer['.id']; if (!id) return; void run(async () => { const next = await window.exitflowInterfaces.removePeer(rows.token, id); if (alive.current) { setRows(next); setEditing(undefined); } }); }}>حذف</button></div></article>; }) : <p className="empty">هنوز peerی به این اینترفیس اضافه نشده است.</p>}</div>
          <div className="peer-manager-actions"><button type="button" className="success" disabled={busy} onClick={() => { setEditing(null); setStatus(''); }}>افزودن peer دستی</button>
          <button type="button" disabled={busy || !rows} onClick={() => { if (!rows) return; void run(async () => { await window.exitflowInterfaces.managedPeer(rows.token); close(); }); }}>افزودن peer با IP خروجی سرور</button></div>
          {editing !== undefined && <fieldset id="wireguardPeerFields" key={editing?.['.id'] || 'new'} disabled={busy}><legend>{editing ? 'ویرایش peer' : 'افزودن peer'}</legend><PeerFields peer={editing || undefined} managed={editing?.comment?.startsWith('ExitFlow peer ')} /></fieldset>}
        </>}
      </div>
      <footer className="interface-edit-footer"><p role="status">{status}</p><div className="interface-edit-actions"><button type="submit" disabled={busy || (!draft && editing === undefined)}>{draft ? draft.target ? 'ذخیره تغییرات' : 'ایجاد اینترفیس' : editing ? 'ذخیره تغییرات' : 'افزودن peer'}</button><button type="button" disabled={busy} onClick={close}>بستن</button></div></footer>
    </form>
  </dialog>, document.body);
}

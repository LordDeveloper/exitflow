import { reportError } from '../../shared/feedback/report-error';
import { useEffect, useRef, useState } from 'react';
import { SstpEditor } from './SstpEditor';
import { SstpTools } from './SstpTools';
import type { SstpAction, SstpEditorData, SstpSession } from './types';

export function SstpPanel({ individualOnly = false }: { individualOnly?: boolean }) {
  const bridge = window.exitflowSstp;
  const [snapshot, setSnapshot] = useState(bridge.getSnapshot);
  const [status, setStatus] = useState('');
  const [editorStatus, setEditorStatus] = useState('');
  const [editor, setEditor] = useState<SstpEditorData | null>(null);
  const [tool, setTool] = useState<{ id: string; name: string; session: SstpSession } | null>(null);
  const [pending, setPending] = useState(false);
  const running = useRef(false);
  const generation = useRef(0);
  const editorSession = useRef<SstpSession | null>(null);
  useEffect(() => {
    const update = () => setSnapshot(bridge.getSnapshot());
    const reset = () => { generation.current++; editorSession.current = null; setEditor(null); setTool(null); setStatus(''); setEditorStatus(''); };
    const message = (event: WindowEventMap['exitflow:sstp-status']) => {
      if (event.detail.editor) setEditorStatus(event.detail.message);
      else setStatus(event.detail.message);
    };
    window.addEventListener('exitflow:sstp-update', update);
    window.addEventListener('exitflow:sstp-status', message);
    window.addEventListener('exitflow:sstp-reset', reset);
    window.addEventListener('exitflow:client-busy', update);
    return () => {
      generation.current++;
      window.removeEventListener('exitflow:sstp-update', update);
      window.removeEventListener('exitflow:sstp-status', message);
      window.removeEventListener('exitflow:sstp-reset', reset);
      window.removeEventListener('exitflow:client-busy', update);
    };
  }, [bridge]);

  async function run(action: (session: SstpSession) => Promise<void>, session?: SstpSession, editing = false) {
    if (running.current) return;
    running.current = true;
    setPending(true);
    const token = generation.current;
    const setMessage = editing ? setEditorStatus : setStatus;
    let owned = false;
    let active = session;
    try {
      active ??= bridge.startSession();
      owned = await active.acquire();
      if (!owned) return;
      setMessage('در حال اجرا…');
      await action(active);
      if (token === generation.current && active.isCurrent()) setMessage('');
    } catch (error) {
      if (token === generation.current) { setMessage(''); reportError('عملیات SSTP انجام نشد', error); }
    } finally {
      if (owned) active?.release();
      running.current = false;
      setPending(false);
      setSnapshot(bridge.getSnapshot());
    }
  }
  const busy = pending || snapshot.busy;
  const act = (id: string, action: SstpAction) => void run(async (session) => { await session.action(id, action); });
  return <>
    <section className="card">
      <div className="relay-board-head"><h2>{individualOnly ? 'اتصال‌های مستقل SSTP' : 'اینترفیس‌های SSTP'}</h2><div className="section-actions">
        <button type="button" className="success compact" disabled={busy || !snapshot.monitoring} onClick={() => void run(async () => { await bridge.create(); })}>ایجاد اینترفیس جدید</button>
        <button type="button" className="info compact" disabled={busy} onClick={() => void bridge.refresh()}>همگام‌سازی</button>
      </div></div>
      <p role="status">{status}</p>
      <div className="client-cards" data-empty="اینترفیس SSTP مدیریت‌شده‌ای وجود ندارد.">{snapshot.cards.filter(card => !individualOnly || !card.serverExit?.parent_id).map((card) => <article key={card.id} className="client-card" data-presence={card.disabled ? 'off' : 'on'}>
        <div className="relay-board-head"><strong>{card.name}</strong><span>{card.state}</span></div>
        <p dir="ltr">{card.connection}</p><p dir="ltr">{card.traffic}</p><p dir="ltr">{card.probe}</p><p>{card.detail}</p>
        <div className="section-actions">
          <button type="button" className="compact" disabled={busy} onClick={() => void run(async (session) => { const data = await session.editor(card.id); if (session.isCurrent()) { editorSession.current = session; setEditorStatus('RouterOS ' + data.version); setEditor(data); } })}>ویرایش</button>
          <button type="button" className="compact" disabled={busy} onClick={() => act(card.id, card.disabled ? 'connect' : 'disconnect')}>{card.disabled ? 'اتصال' : 'قطع'}</button>
          <button type="button" className="compact" disabled={busy} onClick={() => act(card.id, 'restart')}>اتصال مجدد</button>
          <button type="button" className="compact" disabled={busy} onClick={() => { try { setTool({ id: card.id, name: card.name, session: bridge.startSession() }); } catch (error) { reportError('عیب‌یابی SSTP', error); } }}>پینگ و عیب‌یابی</button>
          <button type="button" className="compact" disabled={busy} onClick={() => act(card.id, 'repair')}>همگام‌سازی تنظیمات</button>
          <button type="button" className="compact" onClick={bridge.clients}>دستگاه‌ها</button>
          {!card.disabled && <button type="button" className="compact" onClick={() => bridge.addClient(card.id)}>افزودن دستگاه</button>}
          <button type="button" className="compact" disabled={busy} onClick={() => act(card.id, 'delete')}>حذف</button>
        </div>
      </article>)}</div>
    </section>
    {editor && <SstpEditor key={editor.id} data={editor} busy={busy} status={editorStatus} close={() => { setEditor(null); editorSession.current = null; }} save={async (data) => {
      const session = editorSession.current;
      if (!session) return;
      await run(async (current) => { if (await current.save(editor.id, data)) setEditor(null); }, session, true);
    }} />}
    {tool && <SstpTools {...tool} open close={() => setTool(null)} />}
  </>;
}

import { useEffect, useRef, useState } from 'react';
import { Icon } from '../../shared/Icon';
import { reportError } from '../../shared/feedback/report-error';
import type { BulkPeerProgress, TunnelController } from './tunnel-types';

const labels = {
  pending: 'در صف',
  running: 'در حال ساخت',
  done: 'پیکربندی شد',
  failed: 'ناموفق',
};

export function BulkPeerDialog({ controller, close }: { controller: TunnelController; close(): void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const running = useRef(false);
  const [busy, setBusy] = useState(false);
  const [rows, setRows] = useState<BulkPeerProgress[]>(() => controller.bulkStatus?.() ?? []);
  const [loading, setLoading] = useState(rows.length === 0);
  const [failedToLoad, setFailedToLoad] = useState(false);
  const [started, setStarted] = useState(rows.length > 0);
  useEffect(() => {
    const element = dialog.current!;
    element.showModal();
    return () => element.close();
  }, []);
  useEffect(() => {
    if (started) return;
    let active = true;
    void controller.addresses(controller.selected).then(inventory => {
      if (!active) return;
      const available = new Map(inventory.addresses.map(row => [row.address, row]));
      setRows([...available.values()].map(({ address, interface: uplink }) =>
        ({ address, interface: uplink, state: 'pending', message: '' })));
    }).catch(error => {
      if (active) {
        setFailedToLoad(true);
        reportError('دریافت ظرفیت نود انجام نشد', error);
      }
    }).finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [controller, started]);

  const done = rows.filter(row => row.state === 'done').length;
  const failed = rows.filter(row => row.state === 'failed').length;
  const complete = started && rows.length === done + failed;
  const canRun = !loading && !busy && rows.length > done && controller.isCurrent();

  async function run() {
    if (!canRun || running.current || !controller.createAll) return;
    running.current = true;
    setBusy(true);
    setStarted(true);
    try {
      setRows(await controller.createAll(setRows));
    } catch (error) {
      reportError('افزودن تمام ظرفیت انجام نشد', error);
    } finally {
      running.current = false;
      setBusy(false);
    }
  }

  function dismiss() {
    if (running.current) return;
    if (controller.bulkStatus?.().some(row => row.state !== 'done')) return;
    controller.close();
    close();
  }

  return <dialog ref={dialog} className="interface-tool-dialog bulk-peer-dialog" aria-labelledby="bulkPeerTitle"
    onCancel={event => { event.preventDefault(); dismiss(); }}>
    <header className="peer-manager-header">
      <div><h2 id="bulkPeerTitle">افزودن تمام ظرفیت</h2><p>{controller.targetName || controller.targetId}</p></div>
      <span className="peer-count-badge"><Icon name="peers" size={20} /></span>
    </header>
    <div className="interface-edit-body">
      <div className="bulk-peer-progress">
        <p role="status">{loading ? 'در حال دریافت IPهای آزاد…'
          : failedToLoad ? 'ظرفیت نود دریافت نشد.'
          : !rows.length ? 'IP آزاد برای این نود وجود ندارد.'
          : started ? `${done + failed} از ${rows.length} IP بررسی شد · ${done} موفق${failed ? ` · ${failed} ناموفق` : ''}`
          : `${rows.length} IP آزاد. برای هر IP یک Peer با تنظیمات پیش‌فرض نود ساخته می‌شود.`}</p>
        {rows.length > 0 && <progress aria-label="پیشرفت ساخت Peerها" max={rows.length} value={done + failed} />}
      </div>
      {!!rows.length && <ul className="bulk-peer-list">
        {rows.map(row => <li key={row.address} data-state={row.state}>
          <div className="bulk-peer-row"><bdi>{row.address} · {row.interface}</bdi><span className="badge">{labels[row.state]}</span></div>
          {row.message && <small className="muted">{row.message}</small>}
        </li>)}
      </ul>}
    </div>
    <footer className="interface-edit-footer"><div className="interface-edit-actions">
      {canRun && <button type="button" className="success" onClick={() => void run()}>{started
        ? complete ? 'تلاش دوباره برای موارد ناموفق' : 'ادامهٔ ساخت'
        : 'ساخت همهٔ Peerها'}</button>}
      {busy ? <button type="button" disabled>در حال ساخت…</button>
        : controller.bulkStatus?.().some(row => row.state !== 'done')
          ? <button type="button" onClick={() => { controller.abandon(); close(); }}>صرف‌نظر از ادامه</button>
          : <button type="button" onClick={dismiss}>بستن</button>}
    </div></footer>
  </dialog>;
}

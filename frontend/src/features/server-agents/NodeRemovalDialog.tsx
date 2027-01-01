import { useEffect, useRef, useState } from 'react';
import { Icon } from '../../shared/Icon';

export type RemovalStage = 'prepare' | 'server' | 'router' | 'finish';
export interface NodeRemovalProgress {
  name: string; stage: RemovalStage; state: 'running' | 'done' | 'failed';
  serverDone: number; serverTotal: number; routerDone: number; routerTotal: number;
  detail: string; error?: string; startedAt: number;
}
const stages: { key: RemovalStage; label: string; hint: string }[] = [
  { key: 'prepare', label: 'بررسی اتصال و خروجی‌ها', hint: 'شناسایی Peerهای همین داشبورد' },
  { key: 'server', label: 'حذف Peerها از سرور', hint: 'پاک‌سازی گروهی؛ نود سرور حفظ می‌شود' },
  { key: 'router', label: 'پاک‌سازی خروجی‌های روتر', hint: 'انتقال کلاینت‌ها و حذف مسیرهای وابسته' },
  { key: 'finish', label: 'به‌روزرسانی داشبورد', hint: 'حذف نود از فهرست این داشبورد' },
];
const number = (value: number) => value.toLocaleString('fa-IR');

export function NodeRemovalDialog({ progress, close, retry }: {
  progress: NodeRemovalProgress; close(): void; retry(): void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [now, setNow] = useState(Date.now);
  const running = progress.state === 'running';
  useEffect(() => {
    const element = dialog.current!;
    element.showModal();
    return () => element.close();
  }, []);
  useEffect(() => {
    if (!running) return;
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [running]);
  const index = stages.findIndex(stage => stage.key === progress.stage);
  const fraction = progress.stage === 'server' && progress.serverTotal ? progress.serverDone / progress.serverTotal
    : progress.stage === 'router' && progress.routerTotal ? progress.routerDone / progress.routerTotal : 0;
  const percent = progress.state === 'done' ? 100 : Math.floor((index + fraction) / stages.length * 100);
  const elapsed = Math.max(0, Math.floor((now - progress.startedAt) / 1000));
  return <dialog ref={dialog} className="interface-tool-dialog node-removal-dialog" aria-labelledby="nodeRemovalTitle"
    aria-describedby="nodeRemovalHint" onCancel={event => { event.preventDefault(); if (!running) close(); }}>
    <header className="peer-manager-header"><div><h2 id="nodeRemovalTitle">{progress.state === 'done' ? 'نود از داشبورد حذف شد' : 'حذف نود'}</h2>
      <p dir="auto">{progress.name}</p></div><span className="node-removal-symbol" data-state={progress.state}>
        <Icon name={progress.state === 'done' ? 'check' : progress.state === 'failed' ? 'alert' : 'remove'} size={22} /></span></header>
    <div className="interface-edit-body">
      <div className="node-removal-summary"><strong>{number(percent)}٪</strong><span className="muted">زمان سپری‌شده: {number(elapsed)} ثانیه</span></div>
      <progress aria-label="پیشرفت حذف نود" max={100} value={percent} />
      <p role="status" aria-live="polite">{progress.state === 'done' ? 'پاک‌سازی با موفقیت کامل شد.' : progress.detail}</p>
      <ol className="node-removal-stages">{stages.map((stage, step) => {
        const state = progress.state === 'done' || step < index ? 'done'
          : step === index ? progress.state === 'failed' ? 'failed' : 'running' : 'pending';
        const count = stage.key === 'server' ? [progress.serverDone, progress.serverTotal]
          : stage.key === 'router' ? [progress.routerDone, progress.routerTotal] : null;
        return <li key={stage.key} data-state={state} aria-current={state === 'running' ? 'step' : undefined}>
          <span className="node-removal-step-icon">{state === 'pending' ? number(step + 1)
            : <Icon name={state === 'done' ? 'check' : state === 'failed' ? 'alert' : 'restart'} size={17} />}</span>
          <div><strong>{stage.label}</strong><small>{stage.hint}</small></div>
          {count && <span className="badge">{number(count[0]!)} / {number(count[1]!)}</span>}
        </li>;
      })}</ol>
      {progress.error && <p className="node-removal-error" role="alert">{progress.error}</p>}
      <p id="nodeRemovalHint" className="muted">خود نود سرور و Peerهای داشبوردهای دیگر حفظ می‌شوند.</p>
    </div>
    <footer className="interface-edit-footer"><div className="interface-edit-actions">
      {progress.state === 'failed' && <button type="button" className="success" onClick={retry}>تلاش مجدد</button>}
      <button type="button" className={progress.state === 'done' ? 'success' : 'ghost'} disabled={running} onClick={close}>
        {running ? 'در حال حذف…' : 'بستن'}</button>
    </div></footer>
  </dialog>;
}

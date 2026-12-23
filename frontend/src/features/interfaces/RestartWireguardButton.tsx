import { useState } from 'react';
import { Icon } from '../../shared/Icon';
import { reportError } from '../../shared/feedback/report-error';
import type { InterfacesSnapshot } from './types';

export function RestartWireguardButton({ snapshot, disabled }: { snapshot?: InterfacesSnapshot; disabled?: boolean }) {
  const [busy, setBusy] = useState(false);
  async function restart() {
    if (!snapshot || busy) return;
    setBusy(true);
    try {
      const confirmed = await window.exitflowFeedback?.confirm(
        'اتصال اینترفیس‌های فعال WireGuard برای مدت کوتاهی قطع می‌شود.',
        { title: 'راه‌اندازی مجدد همگانی', acceptLabel: 'راه‌اندازی مجدد' }
      );
      if (confirmed) await window.exitflowInterfaces.action('restartAll', snapshot.session);
    } catch (error) {
      reportError('راه‌اندازی مجدد همگانی کامل نشد', error);
    } finally { setBusy(false); }
  }
  return <button type="button" className="info compact"
    disabled={disabled || busy || !snapshot?.connected || snapshot.busy || snapshot.pingAllBusy
      || !snapshot.cards.some(card => !card.disabled && !card.serverNode && !/^mv-wg-/i.test(card.name))}
    onClick={() => { void restart(); }}><Icon name="restart" size={14} className="inline-icon" /> راه‌اندازی مجدد همگانی</button>;
}

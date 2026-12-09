import { useEffect, useState } from 'react';
import { tabs, type TabId } from '../../app/types';
import { useNavigationStore } from '../../app/state/navigation';
import type { NavigationSnapshot } from './types';

const initialSnapshot: NavigationSnapshot = {
  tab: 'clients', monitoring: false, live: true, clients: 0, wireguard: 0, updatedAt: null,
};

function isTabId(value: unknown): value is TabId {
  return tabs.some((tab) => tab.id === value);
}

export function TabNavigation() {
  const activeTab = useNavigationStore((state) => state.activeTab);
  const setActiveTab = useNavigationStore((state) => state.setActiveTab);
  const [snapshot, setSnapshot] = useState(() => window.exitflowNavigation?.getSnapshot() ?? initialSnapshot);
  const [credentialCount, setCredentialCount] = useState(() => window.exitflowCredentials?.getCount() ?? 0);

  useEffect(() => {
    const handleTabChange = (event: Event) => {
      const tab = (event as CustomEvent<{ tab: unknown }>).detail?.tab;
      if (isTabId(tab)) setActiveTab(tab);
    };
    window.addEventListener('exitflow:tabchange', handleTabChange);
    const update = (event: WindowEventMap['exitflow:navigation']) => {
      setSnapshot(event.detail);
      setActiveTab(event.detail.tab);
    };
    window.addEventListener('exitflow:navigation', update);
    const updateCredentials = (event: WindowEventMap['exitflow:credentials-count']) => setCredentialCount(event.detail.count);
    window.addEventListener('exitflow:credentials-count', updateCredentials);
    setCredentialCount(window.exitflowCredentials?.getCount() ?? 0);
    const saved = window.exitflowNavigation?.getSnapshot();
    if (saved) { setSnapshot(saved); setActiveTab(saved.tab); }
    return () => {
      window.removeEventListener('exitflow:tabchange', handleTabChange);
      window.removeEventListener('exitflow:navigation', update);
      window.removeEventListener('exitflow:credentials-count', updateCredentials);
    };
  }, [setActiveTab]);

  return (
    <>
      <div className="tab-list" role="tablist">
        {tabs.map((tab) => (
          <button
            key={tab.id}
            type="button"
            className={`tab${activeTab === tab.id ? ' active' : ''}`}
            data-tab={tab.id}
            role="tab"
            aria-selected={activeTab === tab.id}
            aria-controls={tab.panel}
            onClick={() => window.exitflowNavigation?.selectTab(tab.id)}
          >
            {tab.label}
            {'countId' in tab && <span className="tab-count" id={tab.countId}>{tab.id === 'clients' ? snapshot.clients : tab.id === 'credentials' ? credentialCount : snapshot.wireguard}</span>}
          </button>
        ))}
      </div>
      <div className="tab-live">
        <button type="button" id="liveToggleBtn" className={`${snapshot.live ? 'warning' : 'success'} compact`} style={{ display: snapshot.monitoring ? 'inline-block' : 'none' }} onClick={() => window.exitflowNavigation?.toggleLive()}>
          {snapshot.live ? 'توقف آپدیت زنده' : 'ادامه آپدیت زنده'}
        </button>
        <span id="liveIndicator" className={`live-dot${snapshot.monitoring && snapshot.live ? '' : ' paused'}`} />
        <span className="muted" id="lastUpdateText">{snapshot.updatedAt ? 'آخرین آپدیت: ' + new Date(snapshot.updatedAt).toLocaleTimeString('fa-IR') : 'بعد از اتصال، هر ۲ ثانیه'}</span>
      </div>
    </>
  );
}

import { useSyncExternalStore, type ReactNode } from 'react';
import { useNavigationStore } from './state/navigation';
import { tabs, type TabId } from './types';
import { TabNavigation } from '../features/navigation/TabNavigation';
import { PanelContent } from '../features/navigation/PanelContent';
import { panelLoading } from '../features/navigation/panel-loading';
import { SessionHeader, LoginCard, SessionStatus } from '../features/session/SessionShell';
import { Devices } from '../features/devices/Devices';
import { Monitoring } from '../features/devices/Monitoring';
import { BrowserBackup } from '../features/browser-backup/BrowserBackup';
import { ChrBackup } from '../features/chr-backup/ChrBackup';
import { CredentialsPanel } from '../features/credentials/CredentialsPanel';
import { DiagnosticsModals } from '../features/diagnostics/DiagnosticsModals';
import { ChrDhcpPanel, ModemsPanel } from '../features/network/NetworkPanels';
import { InterfacesPanel } from '../features/interfaces/InterfacesPanel';
import { RelaysPanel } from '../features/relays/RelaysPanel';
import { SstpPanel } from '../features/sstp/SstpPanel';
import { ServerAgentsPanel } from '../features/server-agents/ServerAgentsPanel';
import { TunnelCreateDialog } from '../features/server-agents/TunnelCreateDialog';
import { SharedFeedback } from '../shared/feedback/SharedFeedback';
import { DesktopUpdate } from '../features/desktop-update/DesktopUpdate';

const panels: Record<TabId, ReactNode> = {
  clients: <Devices />, wireguard: <RelaysPanel />, interfaces: <InterfacesPanel />,
  sstp: <SstpPanel />, serverAgents: <ServerAgentsPanel />, modems: <ModemsPanel />,
  chr: <ChrDhcpPanel />, credentials: <CredentialsPanel />,
  backup: <section className="card"><BrowserBackup /><ChrBackup /></section>,
};

export function App() {
  const active = useNavigationStore(state => state.activeTab);
  const loading = useSyncExternalStore(panelLoading.subscribe, panelLoading.getSnapshot);
  return <>
    <div className="container">
      <DesktopUpdate /><SessionHeader /><LoginCard /><SessionStatus />
      <div className="tab-bar" id="mainTabs"><TabNavigation /></div>
      {tabs.map(tab => <div key={tab.id} id={tab.panel} className="tab-panel" role="tabpanel" hidden={active !== tab.id}
        aria-busy={loading[tab.panel]?.loading || undefined}>
        <PanelContent panel={tab.panel}>{panels[tab.id]}</PanelContent>
      </div>)}
    </div>
    <Monitoring /><DiagnosticsModals /><TunnelCreateDialog /><SharedFeedback />
  </>;
}

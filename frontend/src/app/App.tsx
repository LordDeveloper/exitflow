import { useSyncExternalStore, type ReactNode } from 'react';
import { useNavigationStore } from './state/navigation';
import { tabs, type TabId } from './types';
import { TabNavigation } from '../features/navigation/TabNavigation';
import { PanelContent } from '../features/navigation/PanelContent';
import { panelLoading } from '../features/navigation/panel-loading';
import { SessionHeader, LoginCard, SessionStatus, useSession } from '../features/session/SessionShell';
import { Devices } from '../features/devices/Devices';
import { Monitoring } from '../features/devices/Monitoring';
import { BrowserBackup } from '../features/browser-backup/BrowserBackup';
import { ChrBackup } from '../features/chr-backup/ChrBackup';
import { CredentialsPanel } from '../features/credentials/CredentialsPanel';
import { DiagnosticsModals } from '../features/diagnostics/DiagnosticsModals';
import { ChrDhcpPanel, ModemsPanel } from '../features/network/NetworkPanels';
import { RelaysPanel } from '../features/relays/RelaysPanel';
import { NodeManagement } from '../features/server-agents/NodeManagement';
import { ServerAgentsPanel } from '../features/server-agents/ServerAgentsPanel';
import { TunnelCreateDialog } from '../features/server-agents/TunnelCreateDialog';
import { SharedFeedback } from '../shared/feedback/SharedFeedback';

const panels: Record<Exclude<TabId, 'nodes' | 'nodeInterfaces'>, ReactNode> = {
  clients: <Devices />, wireguard: <RelaysPanel />,
  serverAgents: <ServerAgentsPanel />, modems: <ModemsPanel />,
  chr: <ChrDhcpPanel />, credentials: <CredentialsPanel />,
  backup: <section className="card"><BrowserBackup /><ChrBackup /></section>,
};

export function App() {
  const { authenticated } = useSession();
  const active = useNavigationStore(state => state.activeTab);
  const loading = useSyncExternalStore(panelLoading.subscribe, panelLoading.getSnapshot);
  return <>
    <div className="container">
      <SessionHeader /><LoginCard /><SessionStatus />
      {authenticated && <div className="tab-bar" id="mainTabs"><TabNavigation /></div>}
      {tabs.filter(tab => tab.id !== 'nodes' && tab.id !== 'nodeInterfaces').filter(tab => authenticated || tab.id !== 'serverAgents').map(tab => <div key={tab.id} id={tab.panel} className="tab-panel" role="tabpanel" hidden={active !== tab.id}
        aria-busy={loading[tab.panel]?.loading || undefined}>
        <PanelContent panel={tab.panel}>{panels[tab.id]}</PanelContent>
      </div>)}
      <NodeManagement view={active === 'nodes' ? 'nodes' : active === 'nodeInterfaces' ? 'interfaces' : 'hidden'} />
    </div>
    <Monitoring /><DiagnosticsModals /><TunnelCreateDialog /><SharedFeedback />
  </>;
}

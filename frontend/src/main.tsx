import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { createRoot } from 'react-dom/client';
import { App } from './app/App';
import { initializeDashboard } from './app/bootstrap.js';
import { initializeTheme } from './features/theme/theme';
import './styles.css';

initializeTheme();
initializeDashboard();

const queryClient = new QueryClient({
  defaultOptions: {
    queries: { refetchOnWindowFocus: false, retry: 1 },
  },
});

const root = document.getElementById('root');
if (!root) throw new Error('Dashboard root is missing');
const dashboard = createRoot(root);
let revision = 0;
function renderDashboard() {
  dashboard.render(<QueryClientProvider client={queryClient}><App key={revision} /></QueryClientProvider>);
}
window.addEventListener('exitflow:factory-reset', () => {
  queryClient.clear();
  revision += 1;
  renderDashboard();
});
renderDashboard();

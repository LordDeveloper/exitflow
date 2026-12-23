export function InterfaceEndpointMetrics({ endpoint = '', fallbackHost, fallbackPort }: {
  endpoint?: string; fallbackHost?: string; fallbackPort?: number;
}) {
  const match = /^(?:\[([^\]]+)\]|([^:]+)):(\d+)$/.exec(endpoint);
  const host = match?.[1] || match?.[2] || (endpoint && endpoint !== '—' ? endpoint : fallbackHost) || '—';
  const port = match?.[3] || fallbackPort || '—';
  return <>
    <div><strong dir="ltr">{host}</strong><span>Endpoint</span></div>
    <div><strong dir="ltr">{port}</strong><span>پورت Endpoint</span></div>
  </>;
}

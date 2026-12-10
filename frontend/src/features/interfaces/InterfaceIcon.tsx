const paths: Record<string, string> = {
  peers: 'M8 7a3 3 0 1 0 0-6 3 3 0 0 0 0 6ZM2 15v-2a6 6 0 0 1 12 0v2M17 7a3 3 0 0 1 0 6m1 2a5 5 0 0 1 4 5v2M5 20h8m-4-4v8',
  route: 'M4 17V7a3 3 0 0 1 3-3h10M13 1l4 3-4 3M4 17a3 3 0 1 0 0 6 3 3 0 0 0 0-6',
  swap: 'M7 7h13l-3-3m3 3-3 3M17 17H4l3 3m-3-3 3-3',
  start: 'M8 5v14l11-7z',
  power: 'M12 2v10M6 5a9 9 0 1 0 12 0',
  restart: 'M20 7v5h-5M20 12a8 8 0 1 0-2 6',
  ping: 'M2 12h4l3-8 6 16 3-8h4',
  continuous: 'M2 12h4l3-8 6 16 3-8h4',
  publicIp: 'M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0ZM3 12h18M12 3c5 5 5 13 0 18-5-5-5-13 0-18',
  traffic: 'M7 3v18m-4-4 4 4 4-4M17 21V3m-4 4 4-4 4 4',
  trace: 'M3 18h4l2-7 3 4 3-9 2 5h4',
  mtu: 'M3 7h18v10H3ZM7 7v4m4-4v6m4-6v4m4-4v6',
  game: 'M8 8h8l4 3 1 8-4-3H7l-4 3 1-8 4-3ZM6 12h4m-2-2v4m7-2h.01m3 2h.01',
  edit: 'm15 3 6 6-12 12H3v-6L15 3ZM12 6l6 6',
  install: 'M12 3v12m-4-4 4 4 4-4M4 16v5h16v-5',
  extract: 'M12 21V9m-4 4 4-4 4 4M5 3h14v5H5z',
  remove: 'M3 6h18M9 6V3h6v3M5 6l1 15h12l1-15M10 10v7m4-7v7',
};
export function InterfaceIcon({ name }: { name: string }) {
  return <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={paths[name] || paths.ping} /></svg>;
}

import { useEffect, useId, useState } from 'react';

export const dnsPresets = [
  ['Cloudflare', '1.1.1.1,1.0.0.1'],
  ['Google', '8.8.8.8,8.8.4.4'],
  ['Quad9', '9.9.9.9,149.112.112.112'],
  ['OpenDNS', '208.67.222.222,208.67.220.220'],
] as const;

export function normalizeDns(text: string): string | null {
  const parts = text.trim().split(/[,\s]+/).filter(Boolean);
  if (!parts.length || parts.some(ip => !/^\d{1,3}(\.\d{1,3}){3}$/.test(ip) || ip.split('.').some(part => Number(part) > 255))) return null;
  return parts.map(ip => ip.split('.').map(Number).join('.')).join(',');
}

export function resolveDns(query: string, previous: string): string | null {
  if (!query.trim()) return previous;
  return dnsPresets.find(([label]) => label.toLowerCase() === query.trim().toLowerCase())?.[1] ?? normalizeDns(query);
}

export function DnsPicker({ value, query, onQuery, onCommit, error, setError, disabled }: {
  value: string; query: string; onQuery: (value: string) => void; onCommit: (value: string) => void;
  error: string; setError: (value: string) => void; disabled: boolean;
}) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const [editing, setEditing] = useState(false);
  const [active, setActive] = useState(-1);
  const display = (dns: string) => dnsPresets.find(([, ip]) => ip === dns)?.[0] ?? dns;
  useEffect(() => { if (active >= 0) document.getElementById(`${id}-${active}`)?.scrollIntoView({ block: 'nearest' }); }, [active, id]);
  const needle = editing ? query.trim().toLowerCase() : '';
  const rows: { label: string; value: string; meta: string }[] = dnsPresets.filter(([label, ip]) => !needle || label.toLowerCase().includes(needle) || ip.includes(needle)).map(([label, ip]) => ({ label, value: ip, meta: ip }));
  const typed = normalizeDns(query);
  if (editing && typed && !dnsPresets.some(([, ip]) => ip === typed)) rows.push({ label: 'افزودن ' + typed, value: typed, meta: '' });
  const commit = (dns: string) => { onCommit(dns); onQuery(display(dns)); setEditing(false); setError(''); setOpen(false); setActive(-1); };
  const accept = () => {
    if (!editing) return;
    const dns = resolveDns(query, value);
    if (dns) commit(dns);
    else { setError('نام سرویس را از فهرست انتخاب کنید یا یک IPv4 معتبر وارد کنید.'); setOpen(false); }
  };
  return <label className="dhcp-dns-field">DNS کلاینت‌ها
    <div className="dhcp-dns-combo" onBlur={event => { if (!event.currentTarget.contains(event.relatedTarget)) { accept(); setOpen(false); } }}>
      <input dir="auto" role="combobox" placeholder="جستجو یا IPv4 جدید" spellCheck={false} aria-label="DNS کلاینت‌ها" aria-autocomplete="list" aria-expanded={open} aria-controls={id} aria-activedescendant={open && active >= 0 ? `${id}-${active}` : undefined} autoComplete="off" disabled={disabled} value={query}
        onFocus={event => { event.currentTarget.select(); setEditing(false); setOpen(true); }}
        onChange={event => { onQuery(event.target.value); setEditing(true); setActive(-1); setError(''); setOpen(true); }}
        onKeyDown={event => {
          if (event.key === 'ArrowDown' || event.key === 'ArrowUp') { event.preventDefault(); setOpen(true); if (rows.length) setActive(active < 0 ? (event.key === 'ArrowDown' ? 0 : rows.length - 1) : (active + (event.key === 'ArrowDown' ? 1 : -1) + rows.length) % rows.length); }
          if (event.key === 'Escape') { if (open) event.stopPropagation(); commit(value); }
          if (event.key === 'Enter' && open) { event.preventDefault(); const chosen = active >= 0 ? rows[active]?.value : typed || rows[0]?.value; if (chosen) commit(chosen); }
        }} />
      <ul id={id} className="dhcp-dns-list" role="listbox" hidden={!open} onMouseDown={event => event.preventDefault()}>
        {rows.length ? rows.map((row, index) => <li key={row.value} id={`${id}-${index}`} role="option" aria-selected={index === active} data-current={row.value === value || undefined} className={index === active ? 'active' : ''} onClick={() => commit(row.value)}><span className={row.meta ? undefined : 'dhcp-dns-insert'}>{row.label}</span>{row.meta && <small>{row.meta}</small>}</li>) : <li className="dhcp-dns-empty">موردی پیدا نشد. برای افزودن، یک IPv4 معتبر بنویسید.</li>}
      </ul>
    </div><span role="status">{error}</span>
  </label>;
}

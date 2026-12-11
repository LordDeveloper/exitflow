import { Icon } from '../../shared/Icon';
import { useEffect, useId, useRef, useState } from 'react';

export function DialogPicker({ options, value, disabled, onChange, label, placeholder, searchable = false, name }: {
  options: { value: string; label: string; detail?: string }[]; value: string; disabled: boolean;
  onChange(value: string): void; label: string; placeholder?: string; searchable?: boolean; name?: string;
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const button = useRef<HTMLButtonElement>(null);
  const search = useRef<HTMLInputElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const picker = useRef<HTMLDivElement>(null);
  const id = useId();
  const selected = options.find(option => option.value === value);
  const matches = options.filter(option => query.toLowerCase().trim().split(/\s+/).every(term =>
    `${option.label} ${option.detail ?? ''}`.toLowerCase().includes(term)));
  useEffect(() => {
    if (!open) return;
    if (disabled) { setOpen(false); return; }
    if (searchable) search.current?.focus();
    else (list.current?.querySelector<HTMLButtonElement>('[aria-pressed="true"]')
      ?? list.current?.querySelector<HTMLButtonElement>('button'))?.focus();
  }, [open, searchable, disabled]);
  useEffect(() => {
    if (!open) return;
    const outside = (event: PointerEvent) => {
      if (event.target instanceof Node && !picker.current?.contains(event.target)) setOpen(false);
    };
    document.addEventListener('pointerdown', outside);
    return () => document.removeEventListener('pointerdown', outside);
  }, [open]);
  function choose(key: string) {
    onChange(key);
    setOpen(false);
    button.current?.focus();
  }

  return <div ref={picker} className="peer-picker tunnel-address-picker"
    onKeyDown={event => {
      if (open && event.key === 'Escape') {
        event.preventDefault();
        event.stopPropagation();
        setOpen(false);
        button.current?.focus();
      }
    }}>
    <button ref={button} className="peer-picker-btn" type="button" disabled={disabled}
      aria-label={label} aria-expanded={open} aria-controls={open ? id : undefined}
      aria-haspopup="listbox"
      onClick={() => { setQuery(''); setOpen(current => !current); }}>
      <span className="peer-picker-name" dir="auto">{selected?.label || placeholder || label}</span>
      {selected?.detail && <span className="peer-picker-meta" dir="auto">{selected.detail}</span>}
      <Icon name="chevron" size={15} className="peer-picker-chevron" />
    </button>
    {name && <input type="hidden" name={name} value={value} />}
    {open && <div className="peer-picker-menu">
      {searchable && <input ref={search} type="search" className="peer-picker-search" aria-label={`جست‌وجوی ${label}`}
        placeholder="جست‌وجو" value={query} onChange={event => setQuery(event.target.value)}
        onKeyDown={event => {
          if (event.key === 'Enter') {
            event.preventDefault();
            if (matches[0]) choose(matches[0].value);
          }
        }} />}
      <div className="peer-picker-list" id={id} ref={list} role="listbox">
        {matches.map(({ value: key, label: text, detail }) => <button type="button" className={`peer-option${key === value ? ' active' : ''}`}
          key={key} onClick={() => choose(key)} aria-pressed={key === value}>
          <span className="peer-option-name" dir="auto">{text}</span>{detail && <span className="peer-option-hs" dir="auto">{detail}</span>}
        </button>)}
        {!matches.length && <p className="peer-picker-empty">موردی پیدا نشد.</p>}
      </div>
    </div>}
  </div>;
}

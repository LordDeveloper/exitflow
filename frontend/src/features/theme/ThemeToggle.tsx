import { useSyncExternalStore } from 'react';
import { Moon, Sun } from 'lucide-react';
import { currentTheme, setTheme, subscribeTheme } from './theme';

export function ThemeToggle() {
  const theme = useSyncExternalStore(subscribeTheme, currentTheme);
  const light = theme === 'light';
  const label = light ? 'تغییر به تم تیره' : 'تغییر به تم روشن';
  return <button type="button" className="ghost compact theme-toggle" aria-label={label} title={label}
    aria-pressed={light} onClick={() => setTheme(light ? 'dark' : 'light')}>
    {light ? <Moon size={16} aria-hidden="true" /> : <Sun size={16} aria-hidden="true" />}
    <span>{light ? 'تم تیره' : 'تم روشن'}</span>
  </button>;
}

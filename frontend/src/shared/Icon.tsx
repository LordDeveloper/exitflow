import {
  Activity, ArrowDown, ArrowDownUp, ArrowLeftRight, ArrowUp, Check, ChevronDown, CircleAlert, Download, Gamepad2, Globe,
  Pencil, Play, Power, QrCode, RotateCw, Route, Ruler, Search, Server, Trash2, Upload,
  UserRoundPlus, Waypoints, Wrench, X, type LucideIcon,
} from 'lucide-react';

const icons: Record<string, LucideIcon> = {
  down: ArrowDown,
  up: ArrowUp,
  check: Check,
  search: Search,
  alert: CircleAlert,
  close: X,
  chevron: ChevronDown,
  repair: Wrench,
  peers: UserRoundPlus,
  route: Route,
  swap: ArrowLeftRight,
  start: Play,
  power: Power,
  restart: RotateCw,
  ping: Activity,
  continuous: Activity,
  publicIp: Globe,
  traffic: ArrowDownUp,
  trace: Waypoints,
  mtu: Ruler,
  game: Gamepad2,
  edit: Pencil,
  install: Download,
  download: Download,
  qr: QrCode,
  dns: Server,
  extract: Upload,
  remove: Trash2,
};

export function Icon({ name, size = 17, className }: { name: string; size?: number; className?: string }) {
  const Glyph = icons[name] || Activity;
  return <Glyph size={size} className={className} strokeWidth={1.7} aria-hidden="true" />;
}

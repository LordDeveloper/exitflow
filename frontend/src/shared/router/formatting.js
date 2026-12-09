export function parseRosDuration(value, nowMs = Date.now()) {
  if (value == null) return null;
  const raw = String(value).trim();
  if (!raw) return null;
  if (/^\d{4}-\d{2}-\d{2}/.test(raw)) {
    const parsed = Date.parse(raw.replace(' ', 'T'));
    if (!Number.isNaN(parsed)) return Math.max(0, (nowMs - parsed) / 1000);
  }
  const clock = raw.match(/^(?:(\d+):)?(\d+):(\d+(?:\.\d+)?)$/);
  if (clock) return Number(clock[1] || 0) * 3600 + Number(clock[2]) * 60 + Number(clock[3]);
  const re = /(\d+(?:\.\d+)?)(w|d|h|m|s)/gi;
  let total = 0;
  let found = false;
  let token;
  while ((token = re.exec(raw))) {
    found = true;
    const amount = Number(token[1]);
    const unit = token[2].toLowerCase();
    if (unit === 'w') total += amount * 604800;
    else if (unit === 'd') total += amount * 86400;
    else if (unit === 'h') total += amount * 3600;
    else if (unit === 'm') total += amount * 60;
    else total += amount;
  }
  if (found) return total;
  if (/^\d+(?:\.\d+)?$/.test(raw)) return Number(raw);
  return null;
}

export function formatAge(seconds) {
  if (seconds == null || !Number.isFinite(seconds)) return '';
  const whole = Math.max(0, Math.round(seconds));
  if (whole < 60) return whole + 's';
  const minutes = Math.floor(whole / 60);
  const secs = whole % 60;
  if (minutes < 60) return secs ? minutes + 'm ' + secs + 's' : minutes + 'm';
  const hours = Math.floor(minutes / 60);
  const remMin = minutes % 60;
  return remMin ? hours + 'h ' + remMin + 'm' : hours + 'h';
}

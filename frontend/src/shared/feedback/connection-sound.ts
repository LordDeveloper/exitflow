let context: AudioContext | undefined;

// Browsers require a user gesture before notification audio can play.
export function attachConnectionSound() {
  const unlock = () => {
    try {
      context ??= new AudioContext();
      if (context.state === 'suspended') void context.resume().catch(() => {});
    } catch { /* Toasts remain available when audio is unsupported. */ }
  };
  document.addEventListener('pointerdown', unlock);
  document.addEventListener('keydown', unlock);
  return () => {
    document.removeEventListener('pointerdown', unlock);
    document.removeEventListener('keydown', unlock);
    if (context) void context.close().catch(() => {});
    context = undefined;
  };
}

export function playConnectionSound(connected: boolean) {
  if (!context || context.state !== 'running') return;
  try {
    const start = context.currentTime;
    const gain = context.createGain();
    gain.connect(context.destination);
    gain.gain.setValueAtTime(0, start);
    gain.gain.linearRampToValueAtTime(0.045, start + 0.015);
    gain.gain.linearRampToValueAtTime(0, start + 0.24);
    const tone = context.createOscillator();
    tone.type = 'sine';
    tone.frequency.setValueAtTime(connected ? 520 : 780, start);
    tone.frequency.setValueAtTime(connected ? 780 : 520, start + 0.12);
    tone.connect(gain);
    tone.onended = () => { tone.disconnect(); gain.disconnect(); };
    tone.start(start);
    tone.stop(start + 0.25);
  } catch { /* Audio failure must not interrupt monitoring. */ }
}

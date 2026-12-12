import { useEffect, useRef } from 'react';
import type { MouseEvent, PointerEvent } from 'react';

const controls = 'button,input,select,a,summary,details,label,[role="option"]';
const isControl = (target: EventTarget) => target instanceof Element && Boolean(target.closest(controls));

export function usePeerSelection(toggle: (() => void) | undefined, selecting: boolean) {
  const click = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const hold = useRef<{ id: number; x: number; y: number; timer: ReturnType<typeof setTimeout> } | undefined>(undefined);
  const held = useRef(false);
  function stopHold() {
    clearTimeout(hold.current?.timer);
    hold.current = undefined;
  }
  useEffect(() => () => { clearTimeout(click.current); stopHold(); }, []);
  if (!toggle) return {};
  return {
    tabIndex: 0,
    onClick(event: MouseEvent<HTMLElement>) {
      if (held.current) { held.current = false; return; }
      if (!selecting || isControl(event.target) || event.detail !== 1) return;
      clearTimeout(click.current);
      click.current = setTimeout(toggle, 220);
    },
    onDoubleClick(event: MouseEvent<HTMLElement>) {
      if (isControl(event.target)) return;
      clearTimeout(click.current);
      event.preventDefault();
      toggle();
    },
    onPointerDown(event: PointerEvent<HTMLElement>) {
      held.current = false;
      if (isControl(event.target) || !event.isPrimary || event.button !== 0) return;
      stopHold();
      const { pointerId: id, clientX: x, clientY: y } = event;
      const timer = setTimeout(() => {
        held.current = true;
        toggle();
      }, 500);
      hold.current = { id, x, y, timer };
    },
    onPointerMove(event: PointerEvent<HTMLElement>) {
      const current = hold.current;
      if (current?.id === event.pointerId && Math.hypot(event.clientX - current.x, event.clientY - current.y) > 10) stopHold();
    },
    onPointerUp: stopHold,
    onPointerLeave: stopHold,
    onPointerCancel: stopHold,
    onContextMenu(event: MouseEvent<HTMLElement>) {
      if (hold.current || held.current) event.preventDefault();
    },
    onKeyDown(event: React.KeyboardEvent<HTMLElement>) {
      if (event.target !== event.currentTarget || (event.key !== ' ' && event.key !== 'Enter')) return;
      event.preventDefault();
      if (!event.repeat) toggle();
    },
  };
}

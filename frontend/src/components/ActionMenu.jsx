import React, { useCallback, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';

// Contextual menu for secondary actions: one button opens a short list of actions.
// Keyboard: Enter / Space / ArrowDown open it on the first item, ArrowUp on the last; arrows,
// Home and End move; Escape closes and returns focus to the button; Tab closes. A click outside
// closes it. The menu is positioned `fixed` so a scrolling table does not clip it.
// items: [{ id, label, onSelect(trigger), disabled?, ariaLabel?, dialog? }]. A disabled item stays in
// the list (and in keyboard reach) so the user sees what exists, but does nothing.
export default function ActionMenu({ label, items = [], ariaLabel, className = '', align = 'end' }) {
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState(null);
  const btnRef = useRef(null);
  const menuRef = useRef(null);
  const focusOnOpen = useRef(0);
  const menuId = useId();

  const close = useCallback((refocus) => {
    setOpen(false);
    if (refocus) btnRef.current?.focus();
  }, []);

  const place = useCallback(() => {
    const b = btnRef.current?.getBoundingClientRect();
    if (!b) return;
    const menuH = menuRef.current?.offsetHeight || 0;
    const below = window.innerHeight - b.bottom;
    const up = menuH && below < menuH + 8 && b.top > menuH + 8;
    setPos({
      top: up ? b.top - menuH - 4 : b.bottom + 4,
      left: align === 'end' ? undefined : Math.max(8, b.left),
      right: align === 'end' ? Math.max(8, window.innerWidth - b.right) : undefined,
    });
  }, [align]);

  const openMenu = (focusIndex = 0) => {
    focusOnOpen.current = focusIndex;
    setOpen(true);
  };

  useLayoutEffect(() => {
    if (open) place(); else setPos(null);
  }, [open, place]);

  // Focus an item once the menu is placed (a hidden menu cannot take focus).
  useEffect(() => {
    if (!open || !pos || focusOnOpen.current === null) return;
    const list = [...(menuRef.current?.querySelectorAll('[role="menuitem"]') || [])];
    const i = focusOnOpen.current < 0 ? list.length - 1 : focusOnOpen.current;
    focusOnOpen.current = null;
    list[i]?.focus();
  }, [open, pos]);

  useEffect(() => {
    if (!open) return undefined;
    const onDown = (e) => {
      if (menuRef.current?.contains(e.target) || btnRef.current?.contains(e.target)) return;
      close(false);
    };
    const onMove = () => close(false);
    document.addEventListener('mousedown', onDown);
    window.addEventListener('resize', onMove);
    window.addEventListener('scroll', onMove, true);
    return () => {
      document.removeEventListener('mousedown', onDown);
      window.removeEventListener('resize', onMove);
      window.removeEventListener('scroll', onMove, true);
    };
  }, [open, close]);

  const onButtonKey = (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); openMenu(0); }
    if (e.key === 'ArrowUp') { e.preventDefault(); openMenu(-1); }
  };
  const onMenuKey = (e) => {
    const list = [...menuRef.current.querySelectorAll('[role="menuitem"]')];
    const i = list.indexOf(document.activeElement);
    if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); close(true); }
    else if (e.key === 'Tab') close(false);
    else if (e.key === 'ArrowDown') { e.preventDefault(); list[(i + 1) % list.length]?.focus(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); list[(i - 1 + list.length) % list.length]?.focus(); }
    else if (e.key === 'Home') { e.preventDefault(); list[0]?.focus(); }
    else if (e.key === 'End') { e.preventDefault(); list[list.length - 1]?.focus(); }
  };
  const choose = (it) => {
    if (it.disabled) return;
    const trigger = btnRef.current;
    setOpen(false);
    it.onSelect?.(trigger);
  };

  return (
    <span className={`ux-menu ${className}`.trim()}>
      <button
        ref={btnRef}
        type="button"
        className="esx-btn-ghost ux-menu-btn"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        aria-label={ariaLabel}
        disabled={!items.length}
        onClick={() => (open ? close(false) : openMenu(0))}
        onKeyDown={onButtonKey}
      >
        {label}<span className="ux-menu-caret" aria-hidden="true" />
      </button>
      {open && (
        <div
          ref={menuRef}
          id={menuId}
          role="menu"
          aria-label={ariaLabel || (typeof label === 'string' ? label : undefined)}
          className="ux-menu-list"
          style={pos ? { top: pos.top, left: pos.left, right: pos.right } : { visibility: 'hidden' }}
          onKeyDown={onMenuKey}
        >
          {items.map((it) => (
            <button key={it.id} type="button" role="menuitem" tabIndex={-1} aria-disabled={it.disabled || undefined} aria-label={it.ariaLabel}
              aria-haspopup={it.dialog ? 'dialog' : undefined} onClick={() => choose(it)}>
              {it.label}
            </button>
          ))}
        </div>
      )}
    </span>
  );
}

import type { MouseEvent } from 'react';

/**
 * Safari fallback for native `<dialog closedby="any">` light-dismiss
 * per Modern Web Guidance (`light-dismiss-a-dialog`).
 */
export function handleDialogBackdropClick(e: MouseEvent<HTMLDialogElement>) {
  if (typeof HTMLDialogElement !== 'undefined' && 'closedBy' in HTMLDialogElement.prototype) {
    return;
  }
  const dialog = e.currentTarget;
  if (e.target !== dialog) return;
  const rect = dialog.getBoundingClientRect();
  const inside =
    rect.top <= e.clientY &&
    e.clientY <= rect.top + rect.height &&
    rect.left <= e.clientX &&
    e.clientX <= rect.left + rect.width;
  if (!inside) {
    dialog.close();
  }
}

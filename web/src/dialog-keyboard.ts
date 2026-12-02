// Native showModal owns inertness and Escape. Keep Tab at the modal edges in
// embedded browsers that otherwise let keyboard focus leave the document.
export function containDialogTab(event: KeyboardEvent) {
  if (event.defaultPrevented || event.key !== 'Tab' || event.altKey || event.ctrlKey || event.metaKey) return
  const dialog = event.currentTarget
  if (!(dialog instanceof HTMLDialogElement) || !dialog.open) return

  // Hidden children of a closed disclosure can still report layout rectangles.
  const controls = [...dialog.querySelectorAll<HTMLElement>('a[href],button,input,select,textarea,details > summary:first-of-type,[tabindex]')]
    .filter(element => element.tabIndex >= 0 && !element.matches(':disabled') &&
      !element.closest('[inert], details:not([open]) > :not(summary:first-of-type)') &&
      element.getClientRects().length > 0 && getComputedStyle(element).visibility !== 'hidden')
  const first = controls[0]
  const last = controls.at(-1)
  const active = document.activeElement
  if (!first || !last) {
    event.preventDefault()
    return
  }
  if (event.shiftKey && (active === first || !dialog.contains(active))) {
    event.preventDefault()
    last.focus()
  } else if (!event.shiftKey && (active === last || !dialog.contains(active))) {
    event.preventDefault()
    first.focus()
  }
}

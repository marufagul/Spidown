# Accessibility Statement for Spidown

## Our Commitment

**Spidown** aims to make Windows system diagnostics, resource analysis, and safe cleanup accessible to as many users as possible, including people using keyboard-only navigation, high-contrast displays, magnification, or screen readers. Our goal for the local web dashboard (`ui/index.html`) is conformance with **WCAG 2.1 Level AA**.

---

## Accessibility Measures Implemented

- **Color Contrast & Dual Themes:** Both Dark and Light themes use a high-contrast slate palette pairing clear primary foreground text against solid, non-translucent surfaces (avoiding low-contrast blurred glass panels).
- **Color Never Stands Alone:** Safety tiers combine distinct dot colors with explicit readable text labels (`Safe`, `Caution`, `Protected`, `Read-Only`) and explicit lock/eye icons.
- **Clean Screen Reader Semantics (Zero Emoji Clutter):** Navigation, status badges, and buttons use inline monochrome `<svg>` icons instead of status-glyph emojis, avoiding noisy or inconsistent assistive readout across screen readers.
- **Keyboard Focus & Escape Handling:** Interactive controls expose `:focus-visible` focus rings (`2px` cobalt outline), and pressing `Esc` dismisses the Command Inspector drawer, Script Preview modal, and Apply Confirmation modal.
- **Tabular Numeric Alignment:** Disk (`GB`), Memory (`MB`), and count columns use `font-variant-numeric: tabular-nums` so numbers stay aligned cleanly under zoom and magnification.
- **No Unsolicited Audio, Flashing, or CDN Blocks:** All styles and icons render offline cleanly without flashing transitions or external asset stalls.

---

## Supported Environments

The Spidown dashboard is built for and verified with:

- **Operating System:** Windows 10 and Windows 11 (including standard DPI scaling at `100%`–`200%`)
- **Browsers:** Microsoft Edge and Google Chrome (desktop `--app` window or standard tab)
- **Assistive Technologies:** Compatible with Windows keyboard navigation, Windows Narrator, and NVDA

---

## Known Limitations & Active Improvements

We actively track accessibility gaps so contributors know what still needs improvement:

1. **Modal & Drawer Focus Trapping:** Opening `#drawer`, `#previewModal`, or `#applyModal` currently renders an elevated dialog, but keyboard `Tab` focus is not yet programmatically trapped inside the dialog or automatically restored to the triggering button on close *(tracked for `v0.2`)*.
2. **ARIA Dialog & Live Region Markup:** Adding `role="dialog"`, `aria-modal="true"`, `aria-expanded` on expandable process-tree toggles, and `aria-live="polite"` announcements for dynamically updated Savings totals and toast notifications *(tracked for `v0.2`)*.
3. **Reduced Motion Support:** Adding `@media (prefers-reduced-motion: reduce)` CSS overrides to disable fade/slide/shimmer animations automatically when Windows reduced-motion settings are enabled *(tracked for `v0.2`)*.

---

## Reporting Accessibility Barriers

If you run into a barrier using Spidown with assistive technology, keyboard navigation, magnification, or color perception, please let us know:

- Open an issue via GitHub Issues (**Bug Report** or **Accessibility** details), **or**
- Email **marufagul@gmail.com** with the subject `[Spidown Accessibility]`

Helpful details to include:
- Windows version and DPI/scaling setting
- Browser (`Edge` / `Chrome`) and assistive technology (`Narrator`, `NVDA`, `JAWS`, keyboard-only)
- The affected tab or modal and what prevented completion

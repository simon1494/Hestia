---
name: Hestia
description: A warm, private control room for Docker application updates.
colors:
  bg: "#f6f0e9"
  paper: "#fffaf5"
  ink: "#412b28"
  muted: "#795e56"
  line: "#e2cfc3"
  accent: "#a53f31"
  hover: "#f3e1d6"
  warning: "#f9e7ce"
  warning-ink: "#79451c"
  success: "#246a51"
  success-bg: "#e7f3ed"
  field: "#fffdf9"
  dark-bg: "#241918"
  dark-paper: "#30211f"
  dark-ink: "#f4e6dd"
  dark-muted: "#d1afa0"
  dark-line: "#63483f"
  dark-accent: "#efaa8c"
  dark-hover: "#493029"
  dark-warning: "#473120"
  dark-warning-ink: "#f1ca91"
  dark-success: "#a0d8be"
  dark-success-bg: "#243d34"
  dark-field: "#281b19"
  focus: "#c0613d"
  danger: "#9d352c"
  danger-text: "#fff"
typography:
  headline:
    fontFamily: "DM, sans-serif"
    fontSize: "34px"
    fontWeight: 600
    lineHeight: 1.2
    letterSpacing: "-0.025em"
  title:
    fontFamily: "DM, sans-serif"
    fontSize: "17px"
    fontWeight: 600
    lineHeight: 1.3
  body:
    fontFamily: "DM, sans-serif"
    fontSize: "15px"
    lineHeight: 1.5
  label:
    fontFamily: "DM, sans-serif"
    fontSize: "12px"
rounded:
  code: "4px"
  status: "5px"
  field: "6px"
  button: "7px"
  toast: "8px"
  callout: "10px"
  panel: "12px"
spacing:
  step-4: "4px"
  step-6: "6px"
  step-8: "8px"
  step-10: "10px"
  step-12: "12px"
  step-14: "14px"
  step-16: "16px"
  step-18: "18px"
  step-20: "20px"
  step-24: "24px"
  step-28: "28px"
  step-30: "30px"
  step-32: "32px"
  step-44: "44px"
components:
  button-primary:
    backgroundColor: "{colors.accent}"
    textColor: "{colors.paper}"
    rounded: "{rounded.button}"
    padding: "10px 16px"
  button-primary-dark:
    backgroundColor: "{colors.dark-accent}"
    textColor: "{colors.dark-paper}"
    rounded: "{rounded.button}"
    padding: "10px 16px"
  button-secondary:
    backgroundColor: "{colors.paper}"
    textColor: "{colors.ink}"
    rounded: "{rounded.button}"
    padding: "10px 16px"
  field:
    backgroundColor: "{colors.field}"
    textColor: "{colors.ink}"
    rounded: "{rounded.field}"
    padding: "10px 12px"
  service-panel:
    backgroundColor: "{colors.paper}"
    textColor: "{colors.ink}"
    rounded: "{rounded.panel}"
  status-healthy:
    backgroundColor: "{colors.success-bg}"
    textColor: "{colors.success}"
    rounded: "{rounded.status}"
    padding: "4px 9px"
---

# Design System: Hestia

## Overview

**Creative North Star: The Hearth.** The user's hearth reference is expressed through warm cream surfaces, terracotta controls, and brown text, with ember-like accents in dark mode. The interface feels calm and practical: restrained line icons, explicit status labels, and compact operational information.

This record is extracted from `web/styles.css`, `web/index.html`, and `web/docs.html`. The stylesheet is the implementation authority; token values above describe the current build. Light tokens use the CSS variable names, while `dark-` tokens record the corresponding theme overrides.

**Key Characteristics:**

- Warm, clearly differentiated surfaces in both themes.
- One locally hosted sans-serif family with a compact hierarchy.
- Fine borders and tonal separation instead of shadows.
- Readable operational rows and responsive navigation.

## Colors

### Primary

Terracotta (`accent`) identifies primary controls and selected navigation. The dark theme replaces it with a pale ember tone. Hover surfaces use the dedicated warm `hover` token.

### Neutral

Cream canvas (`bg`), warm paper (`paper`), brown ink (`ink`), and softer secondary text (`muted`) establish the light hierarchy. Their dark counterparts shift the canvas and paper to deep brown while preserving warm text. `line` separates regions; `field` distinguishes editable controls.

### Semantic colors

Green `success` on `success-bg` identifies healthy status. Amber `warning-ink` on `warning` carries update notices, pending states, and errors in this implementation. Destructive removal uses `danger`. Always pair status color with text.

**The Theme Pair Rule.** Use the active CSS custom properties together. Avoid mixing a light surface with its dark text counterpart.

## Typography

The locally hosted DM Sans variable font is registered as `DM`, with a sans-serif fallback and swap loading. Main headings use the headline token, reducing to 29px on mobile. Section titles use 17px; dialog and documentation section headings use 23px. The wordmark uses 30px at weight 650, reducing to 26px on mobile.

Body text is 15px. Supporting copy commonly uses 14px and 13px, with 12px metadata. Documentation paragraphs and list items have a 1.7 line height. Buttons and service names use weight 550. Versions and timestamps use tabular numerals; long image references wrap anywhere. Code uses the browser's monospace family rather than a separately bundled font.

## Layout

Desktop operation uses a fixed left sidebar (236px) and a matching workspace offset. The top bar is 76px tall; the content container has a 1260px maximum width with 44px padding. Service rows use a flexible name column, a 150px version column, and a 140px status column; the later stylesheet rule owns these desktop widths.

At 1100px, the sidebar becomes 210px wide and main padding becomes 30px. At 720px, navigation becomes a horizontal scrollable row above the workspace, the offset disappears, the top bar becomes 60px tall, and main padding becomes 24px vertically and 20px horizontally. Service names take a full row with version and status below; column headings disappear. Dialog actions wrap and configuration fields become one column. At 420px, top-bar padding and gaps tighten.

Documentation has a 900px maximum width and 32px 24px 80px padding. Its contents navigation changes from two columns to one at 720px. Wide documentation tables scroll horizontally. Dialog width is the smaller of 560px and viewport width minus 32px, with a 90svh maximum height.

## Elevation & Depth

There are no box shadows. Paper surfaces, thin borders, warm inset backgrounds, and whitespace establish depth. Dialogs use a translucent backdrop (`rgb(10 20 30 / .55)`). Toasts use inverted ink and paper and sit above page content.

**The Quiet Depth Rule.** Preserve tonal and border-based separation when extending existing surfaces.

## Shapes

Gently rounded controls and larger panels share a restrained form language. Use the recorded radius roles: fields and notes are tighter than service panels and dialogs. Status dots and switch handles are circular; switches use pill tracks. Borders are generally 1px. Line icons use round caps and joins with a 1.6 stroke width, generally at 20px.

## Components

### Buttons

Primary buttons use accent and paper, 10px 16px padding, a 7px radius, and at least 44px height. Secondary buttons use paper, ink, and a line-colored border. Quiet and icon buttons use transparent backgrounds with muted text, gaining a hover surface. Enabled filled buttons darken with a brightness filter of .92; disabled controls use .5 opacity. Focus uses a 3px terracotta outline offset by 3px. Busy actions use a progress cursor.

### Status and update notices

Healthy and pending badges pair semantic text and backgrounds with a small status dot. Update notices use the warning pair and a 10px radius; the action wraps to full width on mobile. Operation feedback has a bordered 7px outline container.

### Service containers

Service panels use paper, a line border, and a 12px radius. Header padding is 22px 24px; normal row padding is 20px 24px. Mobile rows reduce to 16px padding. Borders separate rows without adding independent card shadows.

### Inputs and dialogs

Fields use field backgrounds, ink text, line borders, a 6px radius, 10px 12px padding, and at least 44px height. They share the button focus treatment. Dialogs use 28px padding, reduced to 20px on mobile, and a clear right-aligned action row. Validation messages use the warning pair.

### Navigation

Project navigation uses muted text and transparent surfaces, with accent text and a warm hover surface for the active item. Documentation links use accent text with visible underlines. Links have a 3px accent focus outline offset by 4px. Navigation remains accessible in the compact layout.

### Switches and feedback

Automation switches have a 44px-wide input target and a 26px-high pill track. Checked state shifts the handle by 18px and changes the track to accent. Track and handle transitions last 150ms; toast opacity uses 160ms. Reduced-motion preferences remove transitions.

## Do's and Don'ts

- **Do** preserve paired theme tokens, labeled statuses, visible keyboard focus, and readable contrast.
- **Do** retain the existing warm identity and locally hosted type.
- **Do** let long project names, versions, and image references wrap.
- **Do** use the current responsive reflow and reduced-motion behavior.
- **Don't** add ornamental shadows to the existing flat panel system.
- **Don't** communicate health or update availability by color alone.
- **Don't** replace the actual runtime typography or palette with an unrelated preset.


## Queue and release-note surfaces

The Operations disclosure precedes project content and remains visible without a
selected project. Ordered pending rows show position, target and Cancel; recent results
remain readable after dialogs close. It uses the existing muted, line and accent tokens,
wraps controls on mobile, and never disables configuration due to monitor activity.
Installed and available versions expose understated “Ver cambios” controls. Notes open
in an accessible native dialog as pre-wrapped text; remote HTML is never rendered.

---
name: Wolfee SCA Platform
description: A cool-slate triage desk for security engineers clearing vulnerability queues fast.
colors:
  bg: "#f2f5f9"
  white: "#ffffff"
  card: "#e8edf5"
  hover: "#dde5f0"
  border: "#dce7f2"
  border2: "#c0d0e4"
  text: "#0d1f35"
  sub: "#5a7494"
  dim: "#94aac0"
  crit: "#e0284a"
  high: "#d45a0a"
  med: "#b88a00"
  low: "#1a5fff"
  safe: "#0a9e7e"
  accent: "#1a5fff"
  acc2: "#0a4aee"
  teal: "#0891b2"
  nav: "#0d1f35"
typography:
  display:
    fontFamily: "Geist, sans-serif"
    fontSize: "22px"
    fontWeight: 800
    lineHeight: 1.1
    letterSpacing: "-0.4px"
  title:
    fontFamily: "Geist, sans-serif"
    fontSize: "17px"
    fontWeight: 800
    letterSpacing: "-0.4px"
  body:
    fontFamily: "Geist, sans-serif"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.5
  label:
    fontFamily: "Geist, sans-serif"
    fontSize: "10px"
    fontWeight: 700
    letterSpacing: "0.08em"
  data:
    fontFamily: "Geist Mono, monospace"
    fontSize: "13px"
    fontWeight: 700
    letterSpacing: "-0.03em"
rounded:
  sm: "6px"
  md: "8px"
  lg: "10px"
  xl: "14px"
  pill: "999px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "18px"
  xl: "24px"
components:
  button-primary:
    backgroundColor: "{colors.accent}"
    textColor: "#ffffff"
    rounded: "{rounded.md}"
    padding: "0 14px"
    height: "31px"
  button-primary-hover:
    backgroundColor: "{colors.acc2}"
  button-outline:
    backgroundColor: "{colors.white}"
    textColor: "{colors.sub}"
    rounded: "{rounded.md}"
    padding: "0 14px"
    height: "31px"
  button-danger:
    backgroundColor: "{colors.crit}"
    textColor: "{colors.crit}"
    rounded: "{rounded.md}"
    padding: "0 14px"
    height: "31px"
  card:
    backgroundColor: "{colors.white}"
    rounded: "{rounded.xl}"
    padding: "17px 18px"
  badge-critical:
    backgroundColor: "{colors.crit}"
    textColor: "{colors.crit}"
    rounded: "{rounded.sm}"
    padding: "3px 9px"
  badge-high:
    backgroundColor: "{colors.high}"
    textColor: "{colors.high}"
    rounded: "{rounded.sm}"
    padding: "3px 9px"
  badge-medium:
    backgroundColor: "{colors.med}"
    textColor: "{colors.med}"
    rounded: "{rounded.sm}"
    padding: "3px 9px"
  badge-low:
    backgroundColor: "{colors.low}"
    textColor: "{colors.low}"
    rounded: "{rounded.sm}"
    padding: "3px 9px"
  input-text:
    backgroundColor: "{colors.bg}"
    textColor: "{colors.text}"
    rounded: "{rounded.md}"
    padding: "0 12px"
    height: "36px"
---

# Design System: Wolfee SCA Platform

## 1. Overview

**Creative North Star: "The Triage Desk"**

Wolfee is where an AppSec engineer clears their queue: dozens of findings, one after another, prioritized by exploitability and severity. The system is built for that repeated motion — scan, assess, act, next — not for a first impression. Every screen reads as a cool slate-blue instrument panel: white cards on a pale blue-gray field, an electric alert-blue accent reserved for interactive state and the interface's own attention-getting moments, and a strict severity vocabulary (critical/high/medium/low/safe) that never relies on hue alone.

This system explicitly rejects the legacy-enterprise-scanner look (cluttered chrome, undifferentiated density, Java-Swing-era hierarchy) and the generic-SaaS-template look (cookie-cutter stat cards, purple gradients, stock icon sets). Nothing here is decorative for its own sake — motion, color, and shadow all exist to speed up a triage decision, never to slow one down with flourish.

**Key Characteristics:**
- Cool slate-blue neutrals throughout — no warm tints, ever.
- Electric accent blue (`#1a5fff`) used sparingly, for active/interactive state only.
- Severity is color + label + position, always redundant, never color-alone.
- Mono type (Geist Mono) for every number the user is scanning for a specific value.
- Flat, bordered surfaces at rest; shadow appears only as hover/elevation feedback.
- Fast, short transitions (~120–160ms) — the interface should never feel like it's making the user wait.

## 2. Colors

A cool slate-blue neutral field with one electric accent and a strict, redundant severity vocabulary.

### Primary
- **Electric Alert Blue** (`#1a5fff`, hover `#0a4aee`): the interactive accent — primary buttons, active nav state, links, focus rings. Deliberately vivid against the cool neutrals so it reads as "this is actionable" at a glance. Used sparingly: active states, primary CTAs, selected nav items — never as a body background.

### Secondary
- **Slate Ink** (`#0d1f35`): primary text color and the sidebar/nav-mark gradient anchor. Doubles as the "nav" surface token for any future dark-chrome element.
- **Muted Slate-Blue** (`#5a7494`): secondary text — labels, metadata, subheadings. Always tinted toward the same blue-gray hue family as the background, never neutral gray.
- **Dim Slate** (`#94aac0`): tertiary text and disabled state — the lightest legible tier before something is decorative-only.

### Severity (the vocabulary this whole system exists to serve — never used for anything else)
- **Critical Red** (`#e0284a`): critical severity, active-threat indicators, destructive actions.
- **High Orange** (`#d45a0a`): high severity, public-PoC flags.
- **Medium Amber** (`#b88a00`): medium severity.
- **Low Blue** (`#1a5fff`): low severity — intentionally shares the accent hue; low-severity findings are not urgent enough to need their own alarm color.
- **Safe Teal-Green** (`#0a9e7e`): zero-finding / triaged / resolved state.

### Neutral
- **Field** (`#f2f5f9`): the app background — pale, cool, blue-tinted, never warm or pure white.
- **Surface White** (`#ffffff`): cards, panels, the sidebar, all raised content.
- **Hairline** (`#dce7f2`): default border between surfaces.
- **Hairline Deep** (`#c0d0e4`): emphasis border — inputs, dividers that need to read as structural.
- **Hover Wash** (`#dde5f0`): row/list hover background, one step darker than Field.

### Named Rules
**The No-Warmth Rule.** Every neutral in this system is tinted toward blue-gray, never toward cream, sand, or beige. If a gray reads warm, it's wrong — this is a cool-slate instrument, not an editorial page.

**The Redundant Severity Rule.** A severity color is never the only signal. It is always paired with a text label (`Crit`, `High`, `Med`, `Low`) or an icon. Color alone is prohibited for anything that gates a user decision.

## 3. Typography

**Display/Body Font:** Geist (with system sans-serif fallback)
**Label/Mono Font:** Geist Mono (with system monospace fallback)

**Character:** One geometric sans across the whole interface, distinguished by weight rather than by mixing families — Geist Mono steps in only where a number needs to be scanned precisely (counts, scores, IDs, timestamps). The pairing is intentionally narrow: this is an instrument, not an editorial layout, so type variety would work against scanability.

### Hierarchy
- **Display** (800, 20–22px, letter-spacing -0.4px to -0.5px): page titles (`Overview`, project detail name).
- **Title** (800, 17px, letter-spacing -0.4px): modal titles, section headers.
- **Body** (400–600, 12–13px): default UI text, table cells, descriptions.
- **Label** (700, 9–11px, letter-spacing 0.07–0.09em, uppercase): column headers, stat-card labels, modal field labels — the small structural scaffolding text throughout the grid.
- **Data** (700, 11–40px, Geist Mono, letter-spacing -0.03em): every number the user is hunting for — CVE counts, risk scores, IDs, metadata timestamps. This is the one place weight and mono combine to say "this value matters, read it precisely."

### Named Rules
**The Mono-For-Data Rule.** Any number a user scans a table or dashboard to find — a count, a score, an ID — renders in Geist Mono. Prose and labels never do. This is what lets the eye jump straight to the number across a dense grid.

## 4. Elevation

Flat by default, shadow only as feedback. Cards and rows sit on flat 1px borders (`--border` / `--border2`) at rest — no ambient shadow. Shadow is reserved for two things: hover lift on interactive cards (a small, tight shadow, immediate not diffuse) and true overlays (modals) that need to visually separate from the page behind them.

### Shadow Vocabulary
- **Card hover** (`box-shadow: 0 4px 20px rgba(13,31,53,.08)`, paired with `transform: translateY(-1px)`): the only shadow a resting surface ever gains, and only on hover/interaction.
- **Button accent glow** (`box-shadow: 0 1px 6px rgba(26,95,255,.28)`): a tight, low-radius glow under the primary accent button — reinforces "this is the action," not decorative depth.
- **Modal overlay** (`box-shadow: 0 20px 60px rgba(13,31,53,.16)`, backdrop `blur(4px)` over `rgba(13,31,53,.35)`): the one deliberately heavier shadow in the system, because a modal is the one deliberate interruption.

### Named Rules
**The Flat-At-Rest Rule.** No surface carries a shadow until it is hovered, focused, or is a modal. Borders alone define structure at rest.

## 5. Components

### Buttons
- **Shape:** 8px radius, 31px height, 0 14px padding — small, tight hit targets built for repeated clicking, not first-touch friendliness.
- **Primary (`btn-accent`):** electric blue background, white text, tight accent glow shadow. The one button per view that should draw the eye.
- **Outline (`btn-outline`):** white background, muted-slate text, `border2` hairline; on hover, border and text shift to accent blue. The default secondary action.
- **Danger (`btn-danger`):** critical-red tint background (`rgba(224,40,74,.08)`), critical-red text and border — reserved for destructive/dismissive actions (delete, suppress).
- **Ghost (`btn-ghost`):** translucent white-on-dark, used only inside dark chrome contexts (e.g. over the nav-mark gradient).
- **Hover/Focus:** all transitions at 120ms flat `all` — deliberately fast, no easing drama. Never a bounce.

### Badges
- **Style:** Geist Mono, 11px/700, 3px 9px padding, 6px radius, tinted-background + solid-text pairing (e.g. critical = `rgba(224,40,74,.09)` bg / `#e0284a` text) — never solid-fill, so multiple badges can sit side by side without visual competition.
- **Always paired with a short label** (`Crit`, `High`, `PoC`, `☠ Toxic`) — color is reinforcement, the label is the signal.

### Cards / Containers
- **Corner Style:** 10px (`--r`) for compact elements (act buttons, threat panel), 14px (`--r2`) for cards and panels — the larger radius signals "this is a content surface," the smaller one signals "this is a control."
- **Background:** white on the pale slate field; a stat-card's top accent bar (3px, role-colored) is the only permitted color block on an otherwise white surface.
- **Shadow Strategy:** flat at rest, lift on hover (see Elevation).
- **Border:** 1px `--border` always present — cards are never borderless, even white-on-white.
- **Internal Padding:** 17px 18px for stat/mini-chart cards; list rows use 13px 20px.

### Inputs / Fields
- **Style:** `--bg` fill (not white) at rest, 1.5px `--border2` stroke, 8px radius, 36px height — the filled-not-outlined treatment distinguishes "you can type here" from a card.
- **Focus:** border shifts to accent blue and fill lifts to white — a state change, not a glow.
- **Placeholder:** `--dim`, but held to the same 4.5:1 contrast floor as body text — never left at a defaults-gray that fails contrast.

### Navigation
- **Style:** fixed 228px white sidebar, hairline right border. Nav items are 12px/600 Geist Sans in `--sub`, activating to accent-blue text + a `rgba(accent,.09)` background wash — no full-color fill, ever, on nav items.
- **Icons:** 15×15 stroke-only SVGs (1.8px stroke), tinted `--dim` at rest, accent-blue when active — icon and label always move together.
- **The threat panel** (`.nav-threat`): the one place a diagonal red-to-orange gradient wash is permitted, because it represents literal active threats, not decoration — a pulsing dot plus stacked key/value rows for crit count, KEV count, PoC count, total CVEs.
- **Mobile:** not yet addressed in the current codebase; treat as a gap (see Do's and Don'ts).

### Risk Badge (signature component)
A circular badge (default 44px, list-row use 38px) showing the numeric Dependency-Track-style risk score, filled with a severity-tier color (`safe`→`blue`→`amber`→`orange`→`crit` as score climbs), white Geist Mono numerals, and a subtle `color+"22"` ring for separation from the background. The one place a solid color fill is used instead of a tint — because it functions as a single-glance risk gauge, not a label.

## 6. Do's and Don'ts

### Do:
- **Do** keep every neutral tinted cool blue-gray — background `#f2f5f9`, never cream, sand, or warm-tinted "for elegance."
- **Do** pair every severity color with a text label or icon (Redundant Severity Rule) — colorblind users must be able to triage without hue perception.
- **Do** render every scanned number (counts, scores, IDs) in Geist Mono, 700 weight.
- **Do** keep transitions at ~120–160ms with flat easing — speed reads as "responsive tool," not "polished marketing site."
- **Do** keep cards and rows flat-bordered at rest; shadow only appears on hover or for modals.
- **Do** favor inline actions and bulk operations over nested modals for repeated triage tasks (per PRODUCT.md's "every interaction should shave a click" principle).

### Don't:
- **Don't** use gradients anywhere except the two deliberate, meaning-carrying exceptions: the nav-mark logo tile and the active-threat panel wash. No decorative gradients elsewhere, and never on text.
- **Don't** build stat cards, badges, or panels that could be reskinned for a generic project-management SaaS with zero changes — no purple gradients, no stock icon-pack glyphs, no cookie-cutter "icon + heading + number" tile repeated without severity meaning behind it.
- **Don't** recreate legacy-enterprise-scanner clutter: no dense toolbars without hierarchy, no undifferentiated gray-on-gray panels, no Java-Swing-era nested borders.
- **Don't** use `border-left`/`border-right` as a colored accent stripe on any card, row, or callout — this system uses full borders, background tints, or badges instead.
- **Don't** let placeholder or `--dim` text drop below 4.5:1 contrast just because it's "secondary" — secondary still has to be read under time pressure.
- **Don't** add animation or motion beyond state feedback (hover, focus, entrance stagger on lists) — no scroll-driven choreography, no bounce/elastic easing; this is a tool, not a campaign page.

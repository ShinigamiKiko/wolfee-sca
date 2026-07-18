# Product

## Register

product

## Users

AppSec / security engineers running Wolfee as their primary SCA (software composition analysis) tool. Their job: ingest SBOMs, triage CVE findings across many projects, prioritize by severity/exploitability (KEV, public PoC, risk score), and manage suppression/rules. They work in this tool for extended stretches, scanning dozens of findings per session — screen density and low friction per decision matter more than onboarding polish.

## Product Purpose

Wolfee is a self-hosted SCA platform: upload an SBOM, get vulnerability findings enriched with exploitability signals (OSV, NVD, EPSS, CISA KEV, public PoCs), triage them, and track risk across a portfolio of projects. Success looks like a security engineer clearing their queue faster with fewer misprioritized findings, and having a defensible, at-a-glance view of organizational risk.

## Brand Personality

Sharp, modern, no-nonsense security tooling — the Snyk/Socket.dev register, not legacy enterprise scanner UI. Precise and data-dense without feeling cold: numbers in mono type, severity always legible, generous use of the existing blue-accent/slate palette already established in the codebase. Confident rather than decorative — every pixel earns its place because the user is triaging under time pressure.

## Anti-references

- Legacy enterprise security scanners (Nessus/old Qualys-era): dated chrome, cluttered toolbars, Java-Swing-era density without hierarchy.
- Generic SaaS admin template: cookie-cutter stat cards, purple gradients, stock icon sets, anything that could be reskinned for a project-management tool with no changes.
- Decorative complexity that slows triage: unnecessary animation, modal-heavy flows, anything that adds a click to a repeated action.

## Design Principles

1. **Density serves speed.** This is a tool used for hours at a stretch by specialists — favor information density and scan-ability over generous whitespace and "friendly" spacing.
2. **Severity is never ambiguous.** Critical/high/medium/low must be readable via color, label, and position — never color alone (colorblind-safe by construction, not by accident).
3. **Numbers are data, not decoration.** Mono type for counts/scores/IDs; the existing `--mono` (Geist Mono) treatment for anything the user is scanning for a specific value.
4. **Every interaction should shave a click.** Prioritize inline actions, keyboard-friendly flows, and bulk operations over nested modals for repeated triage tasks.
5. **Trust through restraint.** No gradients, no glassmorphism, no gratuitous motion — authority comes from precision and consistency, not visual flourish.

## Accessibility & Inclusion

WCAG AA baseline: ≥4.5:1 contrast for body text, ≥3:1 for large text/UI components. Severity indicators (crit/high/med/low/safe) must be distinguishable by more than hue alone — pair color with text labels or icons, as the current severity badges already do. Respect `prefers-reduced-motion` for all transitions. Keyboard navigation must reach every triage action, since power users will rely on it for speed.

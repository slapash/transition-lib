# TransState Brand & Art Direction

This document defines the visual identity, naming, color tokens, typography, asset usage rules, and diagramming conventions for **TransState**.

## Brand Identity & Naming

| Context | Canonical Form | Notes |
| --- | --- | --- |
| Display name | **TransState** | Title-cased compound wordmark, never hyphenated or spaced (`Trans State`) |
| CLI / crate name | `trans-state` | Binary `trans-state`, Rust library crate `trans_state` (formerly `tlib`; audit rule IDs retain `TLIB001`–`TLIB008` for continuity) |
| Repository slug | `transition-lib` | Current repository directory name |
| Audit rule prefix | `TLIB001`–`TLIB008` | Preserved for SARIF / CI stability |
| Manifest suffix | `*.transitions.json` | Canonical versioned manifest format |

## Visual Philosophy: Swiss-Technical / Compiler-Blueprint

TransState visualizes **what a program will do before it runs**. Its aesthetic blends Swiss editorial precision with compiler-blueprint clarity:

- **Deterministic geometry:** Crisp grids, hairline dividers (`1px`–`1.5px`), exact angles (`45°` guard diamonds, `90°` orthogonal routing), zero ornamental gradients or playful blobs.
- **Semantic color restraint:** Every chromatic accent maps directly to a formal compiler concept (state, transition, guard, irreversible sink). Decoration never competes with meaning.
- **Dual-theme resilience:** Assets maintain sharp contrast on both GitHub dark (`#0D1117`) and light (`#FFFFFF`) surfaces.
- **High signal-to-noise:** Technical metadata uses monospaced uppercase labels with generous tracking (`0.12em`–`0.16em`).

## Color Palette Tokens

### Core Surfaces & Neutrals

| Token | Hex | Role |
| --- | --- | --- |
| `Deep Obsidian` | `#0B0F17` | Primary badge, emblem frame, and dark canvas background |
| `Blueprint Charcoal` | `#111827` | Subtle surface gradient end / card background |
| `Slate Divider` | `#1E293B` | Hairline borders, blueprint grid ticks, structural rules |
| `Slate Border` | `#334155` | Elevated frame strokes and inactive edges |
| `State Slate` | `#94A3B8` | Neutral state nodes, secondary metadata, subtitles |
| `Ink White` | `#F8FAFC` | Primary wordmark text and high-contrast labels on dark surfaces |

### Semantic Compiler Accents

Every semantic color in TransState diagrams and UI maps 1-to-1 with the transition IR:

| Semantic Concept | Token | Hex | Usage |
| --- | --- | --- | --- |
| **State** | Slate | `#94A3B8` / `#334155` | Idle states, pre/post conditions, `EffectOp::StateChange`, neutral nodes |
| **Transition** | Signal Cyan | `#22D3EE` | Directed transition arrows, `code -> IR -> DSL` edges, reversible effects, `State` wordmark accent |
| **Guard** | Amber Guard | `#F59E0B` | Midpoint diamonds, `ConditionGuard`, confirmation/auth/validation checks, `MEDIUM`/`warning` findings |
| **Irreversible Sink** | Crimson | `#F43F5E` | Destructive/irreversible effects (`Reversibility::No`), `DELETE`/unlink/exec sinks, `HIGH`/`CRITICAL`/`error` findings |

### Accessibility Contrast Guidance

- On `#0B0F17` Deep Obsidian backgrounds:
  - `#F8FAFC` (Ink White): ~18.4:1 contrast ratio
  - `#22D3EE` (Signal Cyan): ~10.8:1 contrast ratio
  - `#F59E0B` (Amber Guard): ~8.9:1 contrast ratio
  - `#94A3B8` (State Slate): ~6.8:1 contrast ratio
  - `#F43F5E` (Crimson): ~5.4:1 contrast ratio

## Typography

| Role | Stack | Weight & Tracking |
| --- | --- | --- |
| Wordmark & Headings | `Inter, ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif` | `700` Bold, `-0.03em` tight tracking |
| Body Copy | Same geometric sans stack | `400` Regular / `500` Medium, normal tracking |
| Code, CLI, IR & Metadata | `ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace` | `500`–`600`, `0.12em`–`0.16em` tracking when uppercase label |

## Asset Usage Rules

| Asset | Format | Role | Rules |
| --- | --- | --- | --- |
| `assets/logo.svg` | Vector SVG (`420×96`) | Primary horizontal README header, docs masthead, dark/light badges | Always prefer SVG for crisp scaling at any DPI. Keep clearspace equal to at least `16px` around the rounded plate. Do not stretch or recolor semantic accents. |
| `assets/logo-mark.png` | Raster PNG | Square icon / avatar / social thumbnail fallback | Use where SVG is disallowed (package registries, chat avatars, app icons). |
| `assets/banner.png` | Raster PNG | Social preview / OpenGraph / release header | Use for GitHub social cards and launch posts; pair with `logo.svg` in repository docs. |

## Diagramming Conventions

When authoring Mermaid or SVG diagrams across `docs/`:

1. **Flow direction:** Left-to-right (`flowchart LR`) for compiler pipelines (`source -> frontend -> IR -> walker -> manifest -> audit/query`). Top-down (`flowchart TD`) for control-flow or decision trees.
2. **Node shapes mirror semantics:**
   - Rounded rectangles `([...])` for **Entry points / Actions** (triggers, CLI commands, IPC channels).
   - Standard rectangles `[...]` for **Compiler stages / Modules** (frontends, IR, walker, query engine).
   - Diamonds `{...}` for **Guards** (`ConditionGuard`, authorization, confirmation dialogs).
   - Double-edged/accented nodes for **Sinks / Outputs** (`*.transitions.json`, SARIF 2.1.0, irreversible OS/FS operations).
3. **Edge labeling:** Label edges with exact IR/schema types or artifact formats (e.g., `IrProgram`, `TransitionLibrary`, `SARIF 2.1.0`).
4. **No invented features:** Every node and edge must correspond to an existing module, trait, rule, or endpoint in the repository.

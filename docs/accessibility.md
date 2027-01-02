# WCAG 2.2 AA conformance report

**Result: partial support. Container Desktop does not claim WCAG 2.2 Level AA conformance.** This is a developer self-evaluation of the full-edition browser demo on 2 January 2027, not independent certification. Keyboard users can operate the workflows below, but resizing still depends on dragging, charts do not have complete text equivalents, and some criteria need further evaluation. A pass on an automated rule is not a pass on a success criterion.

## Scope and method

The sample was the English UI built from the 0.27.0 development tree with the command palette, image updates and engine settings changes. It ran on Windows in headless Microsoft Edge 159.0.4402.78 using Playwright, simulated engine data, the default accent and reduced motion requested. Screens were reviewed at 1600 by 960 CSS pixels; reflow was sampled at 320 by 640. This evaluates the interface, not the accuracy of the demo's registry, signature or engine responses.

The evaluation combined keyboard input, focus and state observations, screenshot review, markup inspection and axe-core 4.14.1 with the tags `wcag2a`, `wcag2aa`, `wcag21a`, `wcag21aa` and `wcag22aa`. It covered these 18 scans, some of which are nested regions rather than entire pages:

| Theme | Whole document | Individual dialog, drawer or section |
|---|---|---|
| Dark | Overview, Containers, Images: Local, Updates, Registries, Settings | Palette, shortcut help, Delete confirmation, Stats, terminal, trusted signer editor, engine network settings, add certificate |
| Light | Settings, Updates | Palette, engine network settings |

The final scans reported **no automated violations**. All 18 left some text contrast checks incomplete, including backgrounds that axe could not resolve. Changes during evaluation included correcting light-theme status colors, naming the pinned image indicator and making the Stats scrolling area focusable. No screen reader, forced-colors mode, native Windows WebView2 or macOS WKWebView session was evaluated. Other pages, external engines, real authentication, file pickers, system dialogs and third-party tools are outside the sample.

## Reproducing the workflows

With the UI served by Trunk, open `/?edition=full` in a fresh browser profile. Use demo data only for the following exercises. See [keyboard controls](keyboard.md), [image updates](image-updates.md) and [engine settings](engine-network.md) for the controls and their effects outside the demo.

1. Press `Tab`, then `Enter` on **Skip to content**. Focus moves to `main`. From sidebar Search, use `Ctrl+K`, the arrow keys and `Page Down`. The active result changes without moving focus out of the search field. `Esc` returns to Search. `?` opens help.
2. Use `g` then `c`. Search for `pause shop-web-1` and then `resume shop-web-1` in the palette. The container changes from Running to Paused and back. Choose `delete shop-web-1`: focus starts on Cancel, `Shift+Tab` moves to Delete and `Tab` returns to Cancel. `Esc` cancels and leaves the row in place. Open Stats and Terminal via the palette; `Shift+Esc` moves from the terminal to a drawer button.
3. Focus Images: Local and press `Right` to select Updates. Check for updates. The demo returned five available, seven current and one not comparable, with both Verified and Unsigned labels. Open the keyless signer editor, type a name and try to save without an identity or issuer. The form reports the missing information. Roll back the shop API tag and use **Use newer image** to restore it. `End` on the tab list selects Registries.
4. Search for `engine proxy`. Focus moves to **Proxies and certificates** in Settings. Invalid HTTP, HTTPS and bypass inputs each produced a text error and disabled Save. Import a demo certificate, copy the HTTP proxy with **Same as HTTP**, save and reload. The demo retained the changes and indicated that a restart is required. Toggle both new-container switches with `Space`. Disable single-key shortcuts and confirm `g` then `c` no longer changes the page. `Ctrl+K` still works; **Focus Add certificate** moves to the real button without activating it.
5. Repeat the palette, Updates and Settings checks in the light theme. At 320 CSS pixels wide, the measured client and scroll widths matched for the palette (299), Updates and Settings pages (248 each) and the network card (226). Focus the multi-column image results region and press `Right` to scroll the table without scrolling the page.

## Success criteria

The table covers the Level A and AA criteria in [WCAG 2.2](https://www.w3.org/TR/WCAG22/). **Supports** means the observations support the criterion in the sampled workflows only. **Partial** identifies a limitation or incomplete coverage. **Not evaluated** means evidence is insufficient. **Not applicable** means the relevant content or interaction was absent from this sample. WCAG 2.2 removed 4.1.1 Parsing.

### Perceivable

| Criterion | Level | Result | Evidence and limitations |
|---|---|---|---|
| 1.1.1 Non-text Content | A | Partial | Controls and the pinned badge have names. Stats shows current values in text but not an equivalent history of each plotted series. |
| 1.2.1 Audio-only and Video-only (Prerecorded) | A | Not applicable | No prerecorded media. |
| 1.2.2 Captions (Prerecorded) | A | Not applicable | No prerecorded synchronized media. |
| 1.2.3 Audio Description or Media Alternative (Prerecorded) | A | Not applicable | No prerecorded video. |
| 1.2.4 Captions (Live) | AA | Not applicable | No live synchronized media. |
| 1.2.5 Audio Description (Prerecorded) | AA | Not applicable | No prerecorded video. |
| 1.3.1 Info and Relationships | A | Partial | Headings, table headers, form labels, tabs and listbox options expose structure. Chart series and terminal output need assistive technology review. |
| 1.3.2 Meaningful Sequence | A | Supports | Palette groups, form labels, table cells and confirmation actions follow the displayed reading order. |
| 1.3.3 Sensory Characteristics | A | Supports | Commands and instructions use control names and keys, not location or color alone. |
| 1.3.4 Orientation | AA | Supports | Portrait and landscape browser viewports both displayed the sampled features without an orientation lock. |
| 1.3.5 Identify Input Purpose | AA | Not applicable | The sampled forms configure software, repositories and certificates, not the user's personal information. |
| 1.4.1 Use of Color | A | Partial | Status words, severity letters and a heavier selected title supplement color. Multiple plotted series still rely on color to distinguish their histories. |
| 1.4.2 Audio Control | A | Not applicable | No autoplay audio. |
| 1.4.3 Contrast (Minimum) | AA | Partial | No remaining automated failures in the sample. Gradient, translucent, hover and custom accent combinations were not exhaustively measured. |
| 1.4.4 Resize Text | AA | Not evaluated | Narrow viewport testing is not a substitute for 200% text resizing. |
| 1.4.5 Images of Text | AA | Supports | Sampled labels, commands, results and errors are rendered as text. |
| 1.4.10 Reflow | AA | Partial | The three feature surfaces fit the narrow viewport. Data tables retain local scrolling; other pages, drawers and short viewport heights need review. |
| 1.4.11 Non-text Contrast | AA | Partial | Focus outlines and state changes are visible in the sample. All control boundaries, graph traces and switch states have not been measured at 3:1. |
| 1.4.12 Text Spacing | AA | Partial | With line height 1.5, paragraph spacing 2em, letter spacing 0.12em and word spacing 0.16em, sampled palette and update labels fit. The HTTPS copy button exceeded its label row but did not overlap the input. Other views and combined spacing and zoom need review. |
| 1.4.13 Content on Hover or Focus | AA | Not evaluated | Browser-provided titles are used for supplementary detail. Custom overlays need a separate dismissal, persistence and hover review. |

### Operable

| Criterion | Level | Result | Evidence and limitations |
|---|---|---|---|
| 2.1.1 Keyboard | A | Partial | The sampled commands, tabs, confirmations and settings work by keyboard. Arbitrary drawer and table column resizing uses pointer handles. |
| 2.1.2 No Keyboard Trap | A | Supports | Escape exits the sampled overlays and restores focus. Shift+Escape leaves the embedded terminal. |
| 2.1.4 Character Key Shortcuts | A | Supports | Settings disables single-key shortcuts; the modifier-based palette remains available. Text entry does not trigger page shortcuts. |
| 2.2.1 Timing Adjustable | A | Partial | The timed `g` sequence has untimed navigation alternatives. Transient notices and error recovery have not all been evaluated. |
| 2.2.2 Pause, Stop, Hide | A | Partial | Live resource figures refresh while the app is visible. The tray pause preference is not a general pause control. |
| 2.3.1 Three Flashes or Below Threshold | A | Not evaluated | No rapid flashes were observed; no flash analysis of arbitrary terminal output was performed. |
| 2.4.1 Bypass Blocks | A | Supports | The first Tab reaches Skip to content and Enter moves focus past navigation. |
| 2.4.2 Page Titled | A | Partial | The document title identifies Container Desktop; individual views change the visible heading rather than the document title. |
| 2.4.3 Focus Order | A | Supports | The sampled palette, confirmation, Images tabs and settings jumps move focus to their intended targets. |
| 2.4.4 Link Purpose (In Context) | A | Not evaluated | Navigation uses named buttons. External and contextual links were not individually evaluated. |
| 2.4.5 Multiple Ways | AA | Supports | Sidebar navigation, palette search and page shortcuts offer alternate routes to the sampled views. |
| 2.4.6 Headings and Labels | AA | Supports | The sampled sections, proxy inputs, certificate controls and signer fields describe their purposes. |
| 2.4.7 Focus Visible | AA | Supports | Keyboard focus is indicated on sampled controls. The palette retains focus in search while highlighting the active option. |
| 2.4.11 Focus Not Obscured (Minimum) | AA | Partial | Focused choices and dialog controls were visible. All combinations of banners, notification overlays, zoom and docked jobs remain untested. |
| 2.5.1 Pointer Gestures | A | Supports | No multipoint or path-dependent gesture is needed for the sampled commands. |
| 2.5.2 Pointer Cancellation | A | Partial | Commands generally act on click, not pointer down. Resizing and cancellation need further review. |
| 2.5.3 Label in Name | A | Partial | Sampled form controls use visible labels. Not every icon, abbreviated action or dynamically generated accessible name has been compared with its visible text. |
| 2.5.4 Motion Actuation | A | Not applicable | No device or user motion input. |
| 2.5.7 Dragging Movements | AA | Partial | Drawer and column handles offer double-click reset or fit, not a non-drag alternative for every width. |
| 2.5.8 Target Size (Minimum) | AA | Partial | Automated checks found no failures. Compact switches, resize handles and spacing exceptions still require manual review. |

### Understandable

| Criterion | Level | Result | Evidence and limitations |
|---|---|---|---|
| 3.1.1 Language of Page | A | Supports | The root element declares English. |
| 3.1.2 Language of Parts | AA | Not applicable | No authored passages in another language in the sample. |
| 3.2.1 On Focus | A | Supports | Focusing a command target does not activate it. |
| 3.2.2 On Input | A | Supports | Search filters results in place; proxy edits and signer fields do not submit automatically. |
| 3.2.3 Consistent Navigation | AA | Supports | The sidebar order and palette entry are shared across the sampled pages. |
| 3.2.4 Consistent Identification | AA | Supports | Equivalent lifecycle actions use the same names in the palette, container list and drawer. |
| 3.2.6 Consistent Help | A | Supports | Keyboard help is available through the same palette command across sampled pages and through Settings. |
| 3.3.1 Error Identification | A | Supports | Proxy and missing signer details are reported in text; invalid proxy settings cannot be saved. |
| 3.3.2 Labels or Instructions | A | Supports | Fields include labels, example proxy formats, bypass guidance, certificate format and signer instructions. |
| 3.3.3 Error Suggestion | AA | Supports | Sampled errors suggest acceptable proxy schemes or the missing identity and issuer. |
| 3.3.4 Error Prevention (Legal, Financial, Data) | AA | Partial | Delete requires confirmation. Rollback can be reversed while both images and the rollback point exist. Not all data-changing operations were evaluated. |
| 3.3.7 Redundant Entry | A | Supports | Same as HTTP copies the proxy address. The sampled processes did not require retyping previously supplied information. |
| 3.3.8 Accessible Authentication (Minimum) | AA | Not evaluated | The demo did not exercise real registry or operating-system sign-in. |

### Robust

| Criterion | Level | Result | Evidence and limitations |
|---|---|---|---|
| 4.1.2 Name, Role, Value | A | Partial | The palette exposes a combobox, active option and listbox. Tabs, pressed filters and switches expose state. Screen reader interoperability remains unverified. |
| 4.1.3 Status Messages | AA | Partial | Result counts, toasts, save notices and errors use live regions or alerts. Announcement order and verbosity during concurrent jobs need listening tests. |

## Follow-up

Priorities are non-drag sizing controls, equivalent chart data, a way to pause live updates and review of transient notices. Repeat the keyboard workflows with NVDA and WebView2 on Windows and VoiceOver and WKWebView on macOS, including zoom, text spacing, high contrast, native dialogs and real sign-in. [Report an accessibility issue](https://github.com/qxsch/ContainerDesktop/issues) with the platform, view, input method and steps; remove credentials and private registry details.

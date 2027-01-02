# Keyboard and accessibility

Container Desktop can be used from the keyboard. This page lists the shortcuts, what the app does for keyboard and screen reader users, and what is not done yet.

## Command palette

Press `Ctrl+K` (`⌘K` on macOS), or `Ctrl+Shift+P`, anywhere in the app, including while typing in a field. The **Search** entry at the top of the sidebar opens it too. Type a few letters of what you want:

- **Go to**: every page, including the Images tabs (**Images: Updates**, **Images: Registries**) and, in the full edition, the sandbox pages.
- **Actions**: new container, pull an image, load a TAR archive, check images for updates, deploy a compose file, new build, new volume, create a network, engine proxy and certificates, and start or stop the built-in engine.
- **Containers**: open any container by name or ID, view logs, terminal, files, stats, connections, topology or configuration, and use the same lifecycle commands as the row and drawer. Running containers offer Pause, Stop and Restart; paused containers offer Resume and Stop. Edit, rename, restart policy, duplicate, commit, export and delete respect the same managed-container and Compose restrictions and confirmations as the menu.
- **Compose**: open a project or run its available actions. Down still asks what to do with volumes.
- **Images**, **Volumes** and **Networks**: open resources and tabs, run or pull tags, check for updates, verify a checked digest, roll back, scan, push, retag, pin, save, clone or back up a volume, inspect networks and more. Deletion still requires confirmation.
- **On this screen**: **Focus** commands move the keyboard to an enabled control on the current screen, including context-specific actions such as filters and form submissions. Review the target and press `Space` or `Enter` to activate it. Inside a modal or menu only that layer's controls are offered; close it before navigating elsewhere.
- **App**: switch the theme, collapse the sidebar, refresh the page, keyboard shortcuts and check for app updates.

Matching ignores case. Every word you type must appear in the command's name or keywords, in any order, so `nginx log` finds the logs of the nginx container; letters in order from the start of a word, such as `shw` for `shop-web`, match too. `↑` and `↓` move through the results (`Page Up` and `Page Down` jump eight), `Enter` runs the highlighted one and `Esc` closes the palette. `?` in an empty search lists all shortcuts. The palette shows each command's shortcut, if it has one.

## Shortcuts

Press `?` to see them in the app. **Settings → Keyboard** lets you turn off single-key shortcuts without losing the palette or the help button.

| Keys | Does |
|---|---|
| `Ctrl+K` (`⌘K`) | Open or close the command palette |
| `?` | Show the keyboard shortcuts |
| `/` | Search the list on this page |
| `Ctrl+B` (`⌘B`) | Collapse or expand the sidebar |
| `Esc` | Close the dialog, menu or drawer on top |
| `g` then `o`, `c`, `p`, `i`, `u`, `v`, `n`, `b`, `k`, `d`, `r`, `s` | Go to Overview, Containers, Compose, Images, Image updates, Volumes, Networks, Builds & cache, Kubernetes, Diagnostics, Resources or Settings |
| `Tab`, `Shift+Tab` | Move between controls; inside a dialog, focus stays in the dialog |
| `Enter` | Open the focused row of a list |
| `Left`, `Right`, `Home`, `End` | Change the selected Images tab while the tab list has focus |
| `Shift+Esc` | Leave the embedded terminal without sending a key to the shell |

Single-key shortcuts (`?`, `/` and the `g` pairs) are ignored while a text field or the terminal has focus, and while a dialog or the palette is open. Press the second key of a `g` pair within 1.5 seconds.

## Focus and screen readers

- **Skip to content**: the first `Tab` on a page shows a button that moves focus past the sidebar to the page.
- **Visible focus**: buttons, links, fields and focusable rows show a focus ring when reached with the keyboard.
- **Rows**: the rows that open something (Containers and their Compose groups, Images, Networks, Identities, files, build history, Sandboxes and sandbox logs) can be reached with `Tab` and opened with `Enter`. Their action buttons appear while the row has focus.
- **Dialogs**: every dialog has the `dialog` role and is named after its heading. Opening one moves focus to its first field or control, `Tab` stays inside it, and closing it returns focus to where it was.
- **Navigation**: the sidebar marks the current page with `aria-current`, and the Images tabs are a tab list.
- **Command palette**: the search field is a combobox that tells screen readers which result is highlighted and how many results there are.

## Accessibility evaluation

See the [WCAG 2.2 AA conformance report](accessibility.md) for the tested workflows, results and remaining limitations. The report is a self-evaluation, not a certification.

Report problems in the [issue tracker](https://github.com/qxsch/ContainerDesktop/issues).

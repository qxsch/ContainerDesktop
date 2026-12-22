#!/bin/bash
# Regenerates macos/cdsbx/patches/macos.patch from the assembled sources in target/cdsbx-macos/src.
#
# To change how the macOS build modifies its copy of crates/cdsbx, cdsbx-init or cdsbx-protocol: run build.sh once
# (it assembles the copy), edit the copy in target/cdsbx-macos/src, then run this script. Files that exist only in
# macos/cdsbx/overlay are left out of the patch; edit those in the overlay itself. The repository's crates are never
# changed: the patch is the difference between them, with the wording of scripts/wording.py, and the copy.
set -euo pipefail
cd "$(dirname "$0")/../../.."
src=target/cdsbx-macos/src
[ -d "$src/crates" ] || { echo "run macos/cdsbx/scripts/build.sh first" >&2; exit 1; }
python3 - "$src" macos/cdsbx/overlay macos/cdsbx/patches/macos.patch <<'EOF'
import difflib, os, sys
src, overlay, out = sys.argv[1:]
sys.path.insert(0, "macos/cdsbx/scripts")
from wording import reword
chunks = []
for crate in ["crates/cdsbx", "crates/cdsbx-init", "crates/cdsbx-protocol"]:
    for root, _, files in sorted(os.walk(os.path.join(src, crate))):
        for name in sorted(files):
            copy = os.path.join(root, name)
            rel = os.path.relpath(copy, src)
            original = rel
            if os.path.exists(os.path.join(overlay, rel)) and not os.path.exists(original):
                continue  # an overlay file, not a change to the Windows sources
            if not os.path.exists(original):
                sys.exit(f"{rel} is new in the copy: add it to {overlay} instead")
            a = reword(rel, open(original, encoding="utf-8").read()).splitlines(keepends=True)
            b = open(copy, encoding="utf-8").read().splitlines(keepends=True)
            if a != b:
                chunks.append(f"diff --git a/{rel} b/{rel}\n")
                chunks.extend(difflib.unified_diff(a, b, f"a/{rel}", f"b/{rel}"))
open(out, "w").write("".join(chunks))
print(f"wrote {out}: {sum(1 for c in chunks if c.startswith('diff --git'))} files")
EOF

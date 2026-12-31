#!/usr/bin/env python3
"""Writes the Homebrew tap's files for one release from the templates next to this script.

    Casks/container-desktop-ui.rb    the UI edition (ContainerDesktop-VERSION-macos-{arm64,x64}-ui.dmg)
    Casks/container-desktop-full.rb  the full edition (ContainerDesktop-VERSION-macos-{arm64,x64}-full.dmg)
    Formula/cdsbx.rb                 cdsbx for Apple silicon (cdsbx-VERSION-macos-arm64.tar.gz)
    cask_renames.json                the UI edition's former name, so that installed copies move to the new one

The checksums come from the release's NAME.sha256 assets ("<sha256>  NAME"), downloaded into CHECKSUMS. A package whose
assets are missing is skipped with a message, so a release without cdsbx still updates the casks.

Usage: render.py --repo OWNER/REPO --tag TAG --version VERSION --checksums DIR --out TAP_DIR
"""
import argparse
import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
CASK_RENAMES = {"container-desktop": "container-desktop-ui"}


def checksums(folder):
    sums = {}
    for path in folder.glob("*.sha256"):
        fields = path.read_text().split()
        if len(fields) >= 2 and re.fullmatch(r"[0-9a-f]{64}", fields[0]):
            sums[fields[1]] = fields[0]
    return sums


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--repo", required=True)
    p.add_argument("--tag", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--checksums", required=True, type=pathlib.Path)
    p.add_argument("--out", required=True, type=pathlib.Path)
    a = p.parse_args()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", a.version):
        sys.exit(f"version must be MAJOR.MINOR.PATCH: {a.version}")
    if not re.fullmatch(r"[A-Za-z0-9._-]+/[A-Za-z0-9._-]+", a.repo) or not re.fullmatch(r"[A-Za-z0-9._-]+", a.tag):
        sys.exit("invalid repository or tag")
    sums = checksums(a.checksums)
    # Casks interpolate the version into their URL when the tag is the usual vVERSION.
    cask_tag = "v#{version}" if a.tag == f"v{a.version}" else a.tag
    v = a.version
    packages = [
        ("container-desktop-ui.rb", "Casks", cask_tag,
         {"ARM64": f"ContainerDesktop-{v}-macos-arm64-ui.dmg", "X64": f"ContainerDesktop-{v}-macos-x64-ui.dmg"}),
        ("container-desktop-full.rb", "Casks", cask_tag,
         {"ARM64": f"ContainerDesktop-{v}-macos-arm64-full.dmg", "X64": f"ContainerDesktop-{v}-macos-x64-full.dmg"}),
        ("cdsbx.rb", "Formula", a.tag, {"CDSBX": f"cdsbx-{v}-macos-arm64.tar.gz"}),
    ]
    written = 0
    for template, folder, tag, assets in packages:
        missing = [name for name in assets.values() if name not in sums]
        if missing:
            print(f"skipped {folder}/{template}: no checksum for {', '.join(missing)}")
            continue
        text = (HERE / "templates" / template).read_text()
        text = text.replace("@REPO@", a.repo).replace("@TAG@", tag).replace("@VERSION@", v)
        for key, name in assets.items():
            text = text.replace(f"@SHA256_{key}@", sums[name])
        leftover = re.findall(r"@[A-Z0-9_]+@", text)
        if leftover:
            sys.exit(f"{template}: unfilled {leftover}")
        target = a.out / folder / template
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text)
        print(f"wrote {folder}/{template} for {v}")
        written += 1
    renames = {old: new for old, new in CASK_RENAMES.items() if (a.out / "Casks" / f"{new}.rb").exists()}
    if renames:
        for old in renames:
            (a.out / "Casks" / f"{old}.rb").unlink(missing_ok=True)
        (a.out / "cask_renames.json").write_text(json.dumps(renames, indent=2) + "\n")
    if written == 0:
        sys.exit("nothing to write: the release has none of the macOS assets")


if __name__ == "__main__":
    main()

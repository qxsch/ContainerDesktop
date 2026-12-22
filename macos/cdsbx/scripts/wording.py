#!/usr/bin/env python3
"""macOS wording for the copy of the cdsbx crates that the macOS build compiles.

Messages and help text name Windows, WHP or OpenVMM where the macOS build uses macOS, Apple's Virtualization
framework or cdsbx-vmm. Each entry replaces one exact phrase in one file. The repository's files never change:
build.sh applies this table to its copy, and refresh-patch.sh applies it before it compares, so the patch holds
only code changes. A phrase that no longer occurs exactly once is reported and skipped.

Usage: wording.py SOURCE_ROOT
"""
import os
import sys

WORDING = {
    "crates/cdsbx/src/cli.rs": [
        ("Experimental: Linux microVM sandboxes on Windows Hypervisor Platform",
         "Experimental: Linux microVM sandboxes on Apple's Virtualization framework"),
        ("separately, including Windows process startup.", "separately, including macOS process startup."),
        ("/// Forward a Windows loopback TCP port to guest loopback.",
         "/// Forward a Mac loopback TCP port to guest loopback."),
        ("/// Map Windows 127.0.0.1 to guest 127.0.0.1", "/// Map Mac 127.0.0.1 to guest 127.0.0.1"),
        ("with a scoped Windows credential alias.", "with a scoped Keychain credential alias."),
        ("including other Windows users;", "including other macOS users;"),
        ('"WHP and {} runtime verified', '"Virtualization framework and {} runtime verified'),
    ],
    "crates/cdsbx/src/policy.rs": [
        ("DNS queries use Windows DNS without filtering", "DNS queries use the Mac's DNS without filtering"),
        ("Always denied: Windows loopback,", "Always denied: Mac loopback,"),
    ],
    "crates/cdsbx/src/policy/firewall.rs": [
        ("names resolve through Windows and are", "names resolve through macOS and are"),
    ],
    "crates/cdsbx/src/policy/hybrid.rs": [
        ("inspected HTTPS terminates on this Windows host;", "inspected HTTPS terminates on this Mac;"),
    ],
    "crates/cdsbx/src/policy/gateway.rs": [
        ("firewall policy applied natively by OpenVMM;", "firewall policy applied natively by cdsbx-vmm;"),
    ],
    "crates/cdsbx/src/policy/yaml.rs": [
        ("OpenVMM does not report individual connections", "cdsbx-vmm does not report individual connections"),
        ('            "OpenVMM",\n', '            "cdsbx-vmm",\n'),
    ],
    "crates/cdsbx/src/workspace.rs": [
        ("too many entries or a Windows path collision", "too many entries or a case-insensitive path collision"),
    ],
}


def reword(rel, text, warn=lambda message: None):
    """Returns `text`, the contents of `rel`, with its macOS wording."""
    for old, new in WORDING.get(rel, []):
        count = text.count(old)
        if count == 1:
            text = text.replace(old, new)
        else:
            warn(f"wording: {rel}: expected one {old!r}, found {count}; skipped")
    return text


def main(root):
    for rel in WORDING:
        path = os.path.join(root, rel)
        with open(path, encoding="utf-8") as f:
            text = f.read()
        changed = reword(rel, text, lambda message: print(message, file=sys.stderr))
        if changed != text:
            with open(path, "w", encoding="utf-8") as f:
                f.write(changed)


if __name__ == "__main__":
    main(sys.argv[1])

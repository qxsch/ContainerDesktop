#!/usr/bin/python3
"""Container Desktop relay. Only public client keys and routed networks are stored."""
import base64
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = Path("/etc/wireguard")


def network(value):
    return ipaddress.IPv4Network(value, strict=True)


def run(*args, **opts):
    subprocess.run(args, check=True, **opts)


def restore(pool, ranges):
    run("ip", "link", "add", "cdwg", "type", "wireguard")
    run("wg", "set", "cdwg", "private-key", "relay.key", "listen-port", "51820")
    run("ip", "link", "set", "cdwg", "mtu", "1380", "up")
    run("ip", "route", "replace", str(pool), "dev", "cdwg")
    for chain, table in (("CD_WG_FORWARD", "FORWARD"), ("CD_WG_INPUT", "INPUT")):
        cmd = ["iptables", "-w"]
        if subprocess.run(cmd + ["-S", chain], capture_output=True).returncode:
            run(*cmd, "-N", chain)
        run(*cmd, "-F", chain)
        if table == "FORWARD":
            for prefix in ranges:
                run(*cmd, "-A", chain, "-i", "cdwg", "!", "-o", "cdwg", "-s", str(pool), "-d", str(prefix), "-j", "ACCEPT")
                run(*cmd, "-A", chain, "-o", "cdwg", "!", "-i", "cdwg", "-d", str(pool), "-s", str(prefix), "-j", "ACCEPT")
            run(*cmd, "-A", chain, "-o", "cdwg", "-j", "DROP")
        else:
            run(*cmd, "-A", chain, "-i", "cdwg", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT")
            for proto in ("tcp", "udp"):
                run(*cmd, "-A", chain, "-i", "cdwg", "-s", str(pool), "-p", proto, "--dport", "53", "-j", "ACCEPT")
        run(*cmd, "-A", chain, "-i", "cdwg", "-j", "DROP")
        if subprocess.run(cmd + ["-C", table, "-j", chain], capture_output=True).returncode:
            run(*cmd, "-I", table, "1", "-j", chain)


def apply(peers):
    config = "[Interface]\nPrivateKey = " + Path("relay.key").read_text().strip() + "\nListenPort = 51820\n"
    for key, prefixes in peers.items():
        config += f"[Peer]\nPublicKey = {key}\nAllowedIPs = {','.join(prefixes)}\n"
    run("wg", "syncconf", "cdwg", "/dev/stdin", input=config, text=True)


def hash_token(token, salt):
    # Salted and memory-hard like any password, though the invitation is already 256 random bits.
    return hashlib.scrypt(token.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32).hex()


def change(action, prefix="", key="", username="", password=""):
    with open("registry.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        pool = network(Path("pool").read_text().strip())
        registry = Path("registry.json")
        state = json.loads(registry.read_text()) if registry.exists() else {"peers": {}, "grants": {}}
        peers, grants = state["peers"], state["grants"]
        if action == "restore":
            restore(pool, [network(p) for p in Path("ranges").read_text().strip().split(",")])
            apply(peers)
            return
        if not network(prefix).subnet_of(pool) or network(prefix).prefixlen > 30:
            raise ValueError("Docker subnet is outside the routed pool")
        prefix = str(network(prefix))
        if action == "invite":
            if not re.fullmatch("[a-zA-Z0-9_.@-]{1,100}", username):
                raise ValueError("Invalid user name")
            token = secrets.token_urlsafe(32)
            salt = secrets.token_bytes(16)
            grants[username] = dict(prefix=prefix, expires=time.time()+900,
                                    salt=salt.hex(), digest=hash_token(token, salt))
        else:
            if not re.fullmatch("[A-Za-z0-9+/]{43}=", key) or base64.b64encode(base64.b64decode(key)).decode() != key:
                raise ValueError("Invalid public key")
            if action == "redeem":
                grant = grants.get(username)
                if not grant or grant["prefix"] != prefix or grant["expires"] < time.time() or not hmac.compare_digest(
                    grant["digest"], hash_token(password, bytes.fromhex(grant.get("salt", "")))
                ) or grant.get("key", key) != key:
                    raise ValueError("Invalid or expired enrollment")
                grant["key"] = key  # Allow retry only for the identical device and prefix.
            if action == "remove":
                if prefix in peers.get(key, []):
                    peers[key].remove(prefix)
                    if not peers[key]:
                        del peers[key]
                state["grants"] = {u: g for u, g in grants.items() if g.get("key") != key or g["prefix"] != prefix}
            elif action in ("add", "redeem"):
                for owner, routes in peers.items():
                    for route in routes:
                        if network(route).overlaps(network(prefix)) and (owner != key or route != prefix):
                            raise ValueError("Docker subnet already assigned")
                if prefix not in peers.setdefault(key, []):
                    peers[key].append(prefix)
            else:
                raise ValueError("Unknown operation")
        tmp = Path("registry.new")
        tmp.write_text(json.dumps(state))
        if action != "invite":
            apply(peers)
        tmp.replace(registry)
        if action == "invite":
            return token
        return subprocess.check_output(["wg", "show", "cdwg", "public-key"], text=True).strip()


class Enroll(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", 0))
            if self.path != "/enroll" or not 0 < size < 2048:
                raise ValueError()
            body = json.loads(self.rfile.read(size))
            result = change("redeem", body["prefix"], body["key"], body["username"], body["password"])
        except (KeyError, TypeError, ValueError, AttributeError):
            time.sleep(1)
            self.send_error(403)
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(result.encode())


if __name__ == "__main__":
    os.umask(0o077)
    os.chdir(ROOT)
    if sys.argv[1] == "serve":
        HTTPServer(("127.0.0.1", 8941), Enroll).serve_forever()
    elif sys.argv[1] == "invite":
        print(change("invite", sys.argv[3], username=sys.argv[2]))
    else:
        result = change(*sys.argv[1:])
        if result:
            print("CD_PEER", result)

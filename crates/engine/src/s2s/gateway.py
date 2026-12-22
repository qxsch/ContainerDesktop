"""One host-network gateway per VNet. Never change Docker's default route."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

os.umask(0o077)
os.chdir("/data")
state = Path("hub.json")
pending = Path("pending")
answer = Path("answer")
dns_ok = Path("/run/dns-ready")
device = os.environ["CD_DEVICE"]
table = str(100000 + int(device[2:9], 16))


def run(*cmd, check=True, **opts):
    return subprocess.run(cmd, check=check, **opts)


def text(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def apply():
    data = json.load(sys.stdin)
    if data["swan"] is None:
        data["swan"] = json.loads(state.read_text())["swan"]
    answer.unlink(missing_ok=True)
    Path("request").write_text(json.dumps(data))
    Path("request").replace(pending)
    for _ in range(300):
        if answer.exists():
            message = answer.read_text()
            if message != "ok":
                sys.exit(message)
            return
        time.sleep(.1)
    sys.exit("Gateway did not acknowledge the configuration")


def stop(child):
    if child and child.poll() is None:
        child.terminate()
        try:
            child.wait(5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


class Gateway:
    def __init__(self):
        self.transport = None
        self.dns = {}
        self.rules = []
        self.policies = []
        self.iface = None
        self.config = None

    def firewall(self, add):
        for table_name, chain, *args in self.rules:
            cmd = ["iptables", "-w", "-t", table_name]
            args += ["-m", "comment", "--comment", device]
            exists = run(*cmd, "-C", chain, *args, check=False, stderr=subprocess.DEVNULL).returncode == 0
            if add and not exists:
                run(*cmd, "-I", chain, "1", *args)
            if not add and exists:
                run(*cmd, "-D", chain, *args, check=False)

    def unroute(self):
        self.firewall(False)
        self.rules.clear()
        for policy in self.policies:
            run("ip", "rule", "del", *policy, check=False, stderr=subprocess.DEVNULL)
        self.policies.clear()
        self.iface = None

    def route(self, iface, config):
        self.unroute()
        self.iface = iface
        chain = "DOCKER-USER" if run("iptables", "-w", "-L", "DOCKER-USER", "-n", capture_output=True, check=False).returncode == 0 else "FORWARD"
        self.rules.append(["filter", chain, "-i", iface, "-j", "DROP"])
        self.rules.append(["filter", "INPUT", "-i", iface, "-j", "DROP"])
        self.rules.append(["filter", "INPUT", "-i", iface, "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"])
        for net in config["hub"]["networks"]:
            for proto in ("udp", "tcp"):
                listener = ["filter", "INPUT", "-d", net["gateway"], "-p", proto, "--dport", "53"]
                self.rules.append(listener + ["!", "-s", net["subnet"], "-j", "DROP"])
        for remote in config["routes"]:
            run("ip", "route", "replace", remote, "dev", iface, "table", table)
            for net in config["hub"]["networks"]:
                local = net["subnet"]
                policy = ["priority", "12000", "from", local, "to", remote, "table", table]
                run("ip", "rule", "del", *policy, check=False, stderr=subprocess.DEVNULL)
                run("ip", "rule", "add", *policy)
                self.policies.append(policy)
                out = ["-s", local, "-d", remote, "-o", iface]
                incoming = ["-s", remote, "-d", local, "-i", iface]
                self.rules.extend([
                    ["raw", "PREROUTING", *incoming, "-j", "ACCEPT"],
                    ["nat", "POSTROUTING", *out, "-j", "ACCEPT"],
                    ["filter", chain, *incoming, "-j", "ACCEPT"],
                    ["filter", chain, *out, "-j", "ACCEPT"],
                    ["mangle", "FORWARD", *out, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu"],
                ])
        self.firewall(True)

    def start(self, cfg):
        hub = cfg["hub"]
        if hub["relay"]:
            if not Path("/sys/class/net", device).exists():
                if run("ip", "link", "add", device, "type", "wireguard", check=False).returncode:
                    self.transport = subprocess.Popen(["wireguard-go", "-f", device])
                    for _ in range(50):
                        if Path("/sys/class/net", device).exists():
                            break
                        time.sleep(.1)
            run("wg", "set", device, "private-key", "client.key", "peer", hub["relay"]["public_key"],
                "endpoint", hub["gateway_ip"] + ":51820", "persistent-keepalive", "25",
                "allowed-ips", ",".join(cfg["routes"]))
            run("ip", "link", "set", device, "mtu", "1380", "up")
            self.route(device, cfg)
        else:
            Path("swanctl.conf").write_text(cfg["swan"])
            self.transport = subprocess.Popen(["sh", "/usr/local/bin/cd-s2s"])

    def resolver(self, hub):
        dns_ok.unlink(missing_ok=True)
        desired = {}
        for net in hub["networks"]:
            if net["dns_servers"]:
                desired[net["gateway"]] = net["dns_servers"]
        for addr, (servers, child) in list(self.dns.items()):
            if desired.get(addr) != servers or child.poll() is not None:
                stop(child)
                del self.dns[addr]
        for addr, servers in desired.items():
            if addr not in self.dns:
                cmd = ["dnsmasq", "--keep-in-foreground", "--pid-file=", "--conf-file=/dev/null", "--bind-interfaces",
                       "--listen-address=" + addr, "--no-hosts", "--no-resolv", "--strict-order"]
                child = subprocess.Popen(cmd + [f"--server={ip}@{addr}" for ip in servers])
                self.dns[addr] = (servers, child)
        if desired:
            time.sleep(.12)
            if any(c.poll() is not None for _, c in self.dns.values()):
                raise RuntimeError("Cannot bind DNS on the Docker bridge. Check the gateway address and port 53.")
            dns_ok.touch()

    def close(self):
        self.resolver({"networks": []})
        self.unroute()
        stop(self.transport)
        self.transport = None
        if Path("/sys/class/net", device).exists():
            run("ip", "link", "del", device, check=False)
        self.config = None

    def configure(self, cfg):
        def transport(c):
            h = c["hub"]
            return h["gateway_ip"], h["relay"], c["routes"], c["swan"], [n["subnet"] for n in h["networks"]]
        if not self.config or transport(cfg) != transport(self.config):
            self.close()
            self.start(cfg)
        self.resolver(cfg["hub"])
        self.config = cfg

    def tick(self, count):
        if self.transport and self.transport.poll() is not None:
            raise RuntimeError("Tunnel process exited")
        if self.config and not self.config["hub"]["relay"]:
            # kernel-libipsec allocates ipsec%d. Only use this container's charon TUN.
            pid = Path("/run/charon.pid")
            if pid.exists():
                for info in Path("/proc", pid.read_text().strip(), "fdinfo").glob("*"):
                    try:
                        fields = info.read_text().splitlines()
                    except FileNotFoundError:
                        continue
                    for field in fields:
                        if field.startswith("iff:"):
                            name = field.split()[1]
                            if self.iface != name or not self.policies:
                                self.route(name, self.config)
            elif self.iface:
                self.unroute()
        if count % 60 == 0:
            self.firewall(True)
            if self.config and any(c.poll() is not None for _, c in self.dns.values()):
                self.resolver(self.config["hub"])


def main():
    if len(sys.argv) > 1:
        apply()
        return
    if not Path("client.key").exists():
        Path("client.key").write_text(text("wg", "genkey") + "\n")
    with open("client.key") as private:
        run("wg", "pubkey", stdin=private, stdout=open("client.pub", "w"))
    gateway = Gateway()
    dns_ok.unlink(missing_ok=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    count = 0
    try:
        if state.exists():
            gateway.configure(json.loads(state.read_text()))
        while True:
            if pending.exists():
                try:
                    gateway.configure(json.loads(pending.read_text()))
                    pending.replace(state)
                    Path("summary.new").write_text(json.dumps(gateway.config["hub"]))
                    Path("summary.new").replace("summary.json")
                    message = "ok"
                except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as error:
                    message = str(error)
                    pending.unlink(missing_ok=True)
                    gateway.close()
                    if state.exists():
                        gateway.configure(json.loads(state.read_text()))
                Path("reply").write_text(message)
                Path("reply").replace(answer)
            gateway.tick(count)
            count += 1
            time.sleep(.25)
    finally:
        gateway.close()


if __name__ == "__main__":
    main()

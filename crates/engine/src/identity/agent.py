"""Serves 169.254.169.254:80 to containers and forwards every request to Container Desktop over
stdin/stdout. It holds no credentials: the app decides what to answer from the caller's address."""

import itertools
import json
import os
import signal
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = 17254
TABLE = "cd_imds"
RULES = f"""
table ip {TABLE} {{
    chain prerouting {{
        type nat hook prerouting priority -110; policy accept;
        ip daddr 169.254.169.254 tcp dport 80 redirect to :{PORT}
    }}
    chain input {{
        type filter hook input priority 0; policy accept;
        tcp dport {PORT} ct status dnat accept
        tcp dport {PORT} drop
    }}
}}
"""

pending = {}
lock = threading.Lock()
out_lock = threading.Lock()
ids = itertools.count(1)


def nft(script):
    subprocess.run(["nft", "-f", "-"], input=script, text=True, check=True)


def remove_rules():
    nft(f"add table ip {TABLE}\ndelete table ip {TABLE}\n")


def send(message):
    with out_lock:
        sys.stdout.write(json.dumps(message) + "\n")
        sys.stdout.flush()


def stop(*_):
    try:
        remove_rules()
    finally:
        os._exit(0)


def read_answers():
    for line in sys.stdin:
        try:
            answer = json.loads(line)
            with lock:
                slot = pending.get(answer["id"])
        except (ValueError, KeyError, TypeError):
            continue
        if slot:
            slot[1] = answer
            slot[0].set()
    stop()


class Handler(BaseHTTPRequestHandler):
    timeout = 30

    def do_GET(self):
        path, _, query = self.path.partition("?")
        request_id = next(ids)
        slot = [threading.Event(), None]
        with lock:
            pending[request_id] = slot
        send({
            "id": request_id,
            "ip": self.client_address[0],
            "method": self.command,
            "path": path,
            "query": query,
            "metadata": self.headers.get("Metadata", ""),
            "forwarded": "X-Forwarded-For" in self.headers,
        })
        slot[0].wait(120)
        with lock:
            del pending[request_id]
        answer = slot[1] or {"status": 500, "body": '{"error":"unknown","error_description":"Container Desktop did not answer"}'}
        body = answer["body"].encode()
        self.send_response(answer["status"])
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_POST = do_PUT = do_DELETE = do_PATCH = do_GET

    def log_message(self, *_):
        pass


def main():
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
        server.daemon_threads = True
        remove_rules()
        nft(RULES)
    except Exception as e:
        send({"error": str(e)})
        sys.exit(1)
    threading.Thread(target=read_answers, daemon=True).start()
    send({"ready": True})
    server.serve_forever()


main()

#!/usr/bin/env python3
"""Exercises scripts/coolify_deploy.sh against a mock Coolify API (no network, no real deploys)."""
import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "coolify_deploy.sh")
PREV, NEW, UUID = "aaa1111", "bbb2222", "app-uuid"


def run(health, build_status):
    """health: sha -> app status once live; build_status: sha -> deployment status."""
    state = {"pinned": PREV, "live": PREV, "patches": [], "deploys": []}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, obj):
            body = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.startswith(f"/api/v1/applications/{UUID}"):
                self.reply({"git_commit_sha": state["pinned"], "status": health.get(state["live"], "exited")})
            elif self.path.split("?")[0] == "/api/v1/deploy":
                # Real Coolify 4.7: "This endpoint has changed to a POST request."
                self.send_response(405)
                self.end_headers()
            elif self.path.startswith("/api/v1/deployments/dep-"):
                sha = state["deploys"][int(self.path.rsplit("-", 1)[1])]
                status = build_status.get(sha, "finished")
                if status == "finished":
                    state["live"] = sha
                self.reply({"status": status})
            else:
                self.send_response(404)
                self.end_headers()

        def do_POST(self):
            if self.path.startswith("/api/v1/deploy?uuid="):
                n = len(state["deploys"])
                state["deploys"].append(state["pinned"])
                self.reply({"deployments": [{"deployment_uuid": f"dep-{n}"}]})
            else:
                self.send_response(404)
                self.end_headers()

        def do_PATCH(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            state["pinned"] = body["git_commit_sha"]
            state["patches"].append(body["git_commit_sha"])
            self.reply({"ok": True})

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    env = dict(os.environ, COOLIFY_DEPLOY_URL=f"http://127.0.0.1:{srv.server_port}/api/v1/deploy",
               COOLIFY_APP_UUID=UUID, COOLIFY_API_TOKEN="test", DEPLOY_SHA=NEW,
               HEALTH_TIMEOUT_SEC="3", DEPLOY_TIMEOUT_SEC="5", POLL_SEC="1")
    proc = subprocess.run(["bash", SCRIPT], env=env, capture_output=True, text=True, timeout=60)
    srv.shutdown()
    return proc.returncode, state, proc.stdout + proc.stderr


def check(name, cond, out):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond:
        print(out)
    return cond


ok = True
code, st, out = run({NEW: "running:healthy", PREV: "running:healthy"}, {})
ok &= check("healthy deploy goes live without rollback", code == 0 and st["patches"] == [NEW] and st["live"] == NEW, out)

code, st, out = run({NEW: "running:unhealthy", PREV: "running:healthy"}, {})
ok &= check("unhealthy deploy rolls back to previous commit", code == 1 and st["patches"] == [NEW, PREV] and st["live"] == PREV, out)

code, st, out = run({PREV: "running:healthy"}, {NEW: "failed"})
ok &= check("failed build rolls back and keeps previous commit live", code == 1 and st["patches"] == [NEW, PREV] and st["live"] == PREV, out)

sys.exit(0 if ok else 1)

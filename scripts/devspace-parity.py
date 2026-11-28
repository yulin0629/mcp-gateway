#!/usr/bin/env python3
"""Check that DevSpace through the gateway behaves the same as DevSpace called directly.

For each machine it compares two paths:
  direct:  the machine's own DevSpace at 127.0.0.1:7676, reached over SSH (its token never leaves the machine)
  gateway: https://mcp-gateway.yulin0629.workers.dev/machines/mcp, with a fresh OAuth grant that is revoked at the end

It checks two things:
  1. tools: name, read-only flag, description and input schema of every tool
  2. behaviour: one scenario (open, write, read, edit, bash, large output, failures, image, show_changes)
     run on both paths in sibling scratch folders under ~/github/.devspace-parity, results compared after
     workspace ids and folder names are normalised

Known, accepted differences are listed in KNOWN and printed, not failed.
Exit 0 = every machine matches; 1 = a difference; 2 = could not run.

Run from the MacBook Pro (SSH to the others; cf-access-login for the Cloudflare Access session that approves the grant):
  python3 -I scripts/devspace-parity.py            # all four
  python3 -I scripts/devspace-parity.py m2 oracle  # some
"""
import base64, hashlib, json, os, re, secrets, subprocess, sys, urllib.error, urllib.parse, urllib.request

GATEWAY = "https://mcp-gateway.yulin0629.workers.dev"
RESOURCE = GATEWAY + "/machines/mcp"
CALLBACK = "https://claude.ai/api/mcp/auth_callback"
UA = {"User-Agent": "devspace-parity/1.0"}  # Cloudflare refuses Python-urllib's default agent
META = {"io.modelcontextprotocol/protocolVersion": "2026-07-28", "io.modelcontextprotocol/clientCapabilities": {}}
# machine -> (gateway server id, SSH alias; "local" = this machine)
MACHINES = {"m2": ("devspace-m2", "m2"), "m4": ("devspace-m4", "m4"),
            "mbp": ("devspace-mbp", "local"), "oracle": ("devspace-oracle", "oracle-cloud")}
SCRATCH = "~/github/.devspace-parity"
KNOWN = [
    "tool _meta (ui, ui/resourceUri) and outputSchema are not forwarded: no workspace or diff panel in clients",
    "initialize instructions are not forwarded (the essentials are in the backend notes / skill)",
    "a gateway call stops after 95 s; the direct path is cut by Cloudflare at about 100 s",
    "events cannot watch DevSpace tools",
]
PNG = base64.b64encode(bytes.fromhex(
    "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
    "0000000d49444154789c6360000002000154a24f5d0000000049454e44ae426082")).decode()
SCENARIO = [  # (tool, arguments); "$W" is replaced by the workspace id
    ("write", {"workspace_id": "$W", "path": "a.txt", "content": "hello\nworld\n"}),
    ("read", {"workspace_id": "$W", "path": "a.txt"}),
    ("edit", {"workspace_id": "$W", "path": "a.txt", "edits": [{"old_text": "world", "new_text": "parity"}]}),
    ("read", {"workspace_id": "$W", "path": "a.txt", "offset": 2, "limit": 1}),
    ("bash", {"workspace_id": "$W", "command": "cat a.txt; echo stderr-line >&2; ls"}),
    ("bash", {"workspace_id": "$W", "command": "echo before; exit 3"}),
    ("bash", {"workspace_id": "$W", "command": "seq 1 50000"}),
    ("bash", {"workspace_id": "$W", "command": f"printf %s {PNG} | base64 -d > dot.png && echo made"}),
    ("read", {"workspace_id": "$W", "path": "dot.png"}),
    ("read", {"workspace_id": "$W", "path": "missing.txt"}),
    ("edit", {"workspace_id": "$W", "path": "a.txt", "edits": [{"old_text": "not there", "new_text": "x"}]}),
    ("show_changes", {"workspace_id": "$W"}),
]

# Runs on the machine: a line-based proxy to its own DevSpace. Reads the token there; prints responses only.
PROXY = r'''
import json, os, sys, urllib.error, urllib.request
tok = json.load(open(os.path.expanduser("~/.devspace/auth.json")))["staticBearerToken"]
for line in sys.stdin:
    q = json.loads(line)
    h = {"Authorization": "Bearer " + tok, "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
         "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": q["method"]}
    if q.get("name"): h["Mcp-Name"] = q["name"]
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": q["method"], "params": q["params"]}).encode()
    try: t = urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:7676/mcp", body, h), timeout=120).read().decode()
    except urllib.error.HTTPError as e: t = e.read().decode()
    d = [l[5:] for l in t.splitlines() if l.startswith("data:")]
    print(json.dumps(json.loads(d[-1] if d else t)), flush=True)
'''


def http(url, data=None, headers=None):
    req = urllib.request.Request(url, data, {**UA, **(headers or {})})
    opener = urllib.request.build_opener(type("N", (urllib.request.HTTPRedirectHandler,), {"redirect_request": lambda *a, **k: None}))
    try:
        with opener.open(req, timeout=130) as r: return r.status, r.read().decode()
    except urllib.error.HTTPError as e: return e.code, e.read().decode()


def sse(text):
    d = [l[5:] for l in text.splitlines() if l.startswith("data:")]
    return json.loads(d[-1] if d else text)


class Gateway:
    """One OAuth grant on /machines/mcp for the whole run."""
    def __init__(self):
        # /oauth/approve is behind Cloudflare Access: sign in with the email code, keep the session in a curl jar.
        login = subprocess.run([os.path.expanduser("~/.local/bin/cf-access-login"), GATEWAY + "/oauth/approve"], capture_output=True, text=True)
        if login.returncode != 0: raise SystemExit("Access login failed: " + login.stderr.strip()[-200:])
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        _, b = http(GATEWAY + "/oauth/register", json.dumps({"client_name": "devspace parity", "redirect_uris": [CALLBACK],
                    "token_endpoint_auth_method": "none"}).encode(), {"Content-Type": "application/json"})
        self.client = json.loads(b)["client_id"]
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        _, page = http(GATEWAY + "/oauth/authorize?" + urllib.parse.urlencode({"response_type": "code", "client_id": self.client,
                       "redirect_uri": CALLBACK, "code_challenge": challenge, "code_challenge_method": "S256", "scope": "mcp", "resource": RESOURCE}))
        flow = re.search(r'/oauth/approve\?flow=([^"]+)"', page).group(1)
        r = subprocess.run(["curl", "-s", "-m", "30", "-b", login.stdout.strip(), "-w", "\n%{http_code}", "--data-urlencode", f"flow={flow}",
                            GATEWAY + "/oauth/approve"], capture_output=True, text=True)
        b, _, status = r.stdout.rpartition("\n")
        if status != "200": raise SystemExit(f"approval refused: {status} {b[:100]}")
        code = urllib.parse.parse_qs(urllib.parse.urlparse(json.loads(b)["redirect"]).query)["code"][0]
        _, b = http(GATEWAY + "/oauth/token", urllib.parse.urlencode({"grant_type": "authorization_code", "code": code, "redirect_uri": CALLBACK,
                    "client_id": self.client, "code_verifier": verifier, "resource": RESOURCE}).encode(), form)
        t = json.loads(b)
        self.access, self.refresh = t["access_token"], t["refresh_token"]

    def rpc(self, tool, args):
        body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args, "_meta": META}}
        _, b = http(RESOURCE, json.dumps(body).encode(), {"Authorization": "Bearer " + self.access, "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2026-07-28", "Mcp-Method": "tools/call", "Mcp-Name": tool})
        return sse(b)

    def tools(self, server):
        r = self.rpc("search_tools", {"server": server})["result"]
        return {t["tool"]: {"readOnly": not t["writes"], "description": t.get("description"), "inputSchema": t["inputSchema"]}
                for t in json.loads(r["content"][0]["text"])["tools"]}

    def call(self, server, tool, args, write):
        return self.rpc("call_write_tool" if write else "call_tool", {"server": server, "tool": tool, "arguments": args}).get("result")

    def revoke(self):
        status, _ = http(GATEWAY + "/oauth/revoke", urllib.parse.urlencode({"token": self.refresh, "client_id": self.client}).encode(),
                         {"Content-Type": "application/x-www-form-urlencoded"})
        return status


class Direct:
    def __init__(self, ssh):
        boot = f"import base64;exec(base64.b64decode('{base64.b64encode(PROXY.encode()).decode()}'))"
        cmd = ["python3", "-u", "-c", boot] if ssh == "local" else ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=30", ssh, f'python3 -u -c "{boot}"']
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def rpc(self, method, params, name=None):
        self.p.stdin.write(json.dumps({"method": method, "params": {**params, "_meta": META}, "name": name}) + "\n")
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        if not line: raise SystemExit("direct proxy closed")
        return json.loads(line)

    def tools(self):
        return {t["name"]: {"readOnly": (t.get("annotations") or {}).get("readOnlyHint") is True, "description": t.get("description"),
                            "inputSchema": t["inputSchema"]} for t in self.rpc("tools/list", {})["result"]["tools"]}

    def call(self, tool, args):
        m = self.rpc("tools/call", {"name": tool, "arguments": args}, tool)
        return m.get("result") or {"isError": True, "content": [{"type": "text", "text": json.dumps(m.get("error"))}]}

    def close(self):
        self.p.stdin.close(); self.p.wait(timeout=30)


def shell(ssh, command):
    cmd = ["zsh", "-c", command] if ssh == "local" else ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=30", ssh, command]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=120)


def normal(result, wid, side):
    """Drop what legitimately differs between the two runs: workspace id, folder name, durations, image bytes order."""
    s = json.dumps(result, sort_keys=True, ensure_ascii=False)
    if wid: s = s.replace(wid, "<WID>")
    s = s.replace(f"run-{side}", "run-SIDE")
    s = re.sub(r'"(duration|elapsed|took)[A-Za-z_]*": ?[0-9.]+', r'"\1": 0', s)
    s = re.sub(r"\b\d+(\.\d+)? ?ms\b", "<ms>", s)
    s = re.sub(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z?", "<time>", s)
    s = re.sub(r"pi-bash-[0-9a-f]+\.log", "pi-bash-<random>.log", s)  # bash saves long output under a random name
    return json.loads(s)


def workspace_id(result):
    sc = (result or {}).get("structuredContent") or {}
    if sc.get("workspace_id"): return sc["workspace_id"]
    m = re.search(r'"?workspace_id"?\s*[:=]\s*"?([A-Za-z0-9_-]+)', "".join(c.get("text", "") for c in (result or {}).get("content", [])))
    return m and m.group(1)


def check(machine, gw):
    server, ssh = MACHINES[machine]
    diffs = []
    direct = Direct(ssh)
    try:
        d_tools, g_tools = direct.tools(), gw.tools(server)
        for name in sorted(set(d_tools) | set(g_tools)):
            if d_tools.get(name) != g_tools.get(name):
                fields = [k for k in ("readOnly", "description", "inputSchema") if (d_tools.get(name) or {}).get(k) != (g_tools.get(name) or {}).get(k)]
                diffs.append(f"tool {name}: " + (", ".join(fields) if name in d_tools and name in g_tools else "missing on " + ("gateway" if name in d_tools else "direct")))
        readonly = {n: t["readOnly"] for n, t in d_tools.items()}
        made = shell(ssh, f"rm -rf {SCRATCH} && mkdir -p {SCRATCH}/run-direct {SCRATCH}/run-gateway && echo ok")
        if "ok" not in made.stdout: raise SystemExit(f"{machine}: cannot make scratch folders: {made.stderr[:200]}")
        runs = {}
        for side in ("direct", "gateway"):
            run = (lambda t, a: direct.call(t, a)) if side == "direct" else (lambda t, a: gw.call(server, t, a, not readonly.get(t, False)))
            opened = run("open_workspace", {"path": f"{SCRATCH}/run-{side}"})
            wid = workspace_id(opened)
            steps = [normal(opened, wid, side)]
            for tool, args in SCENARIO:
                steps.append(normal(run(tool, json.loads(json.dumps(args).replace("$W", wid or ""))), wid, side))
            runs[side] = steps
        for i, (a, b) in enumerate(zip(runs["direct"], runs["gateway"])):
            if a != b:
                label = "open_workspace" if i == 0 else SCENARIO[i - 1][0]
                x, y = json.dumps(a, ensure_ascii=False, sort_keys=True), json.dumps(b, ensure_ascii=False, sort_keys=True)
                at = next((k for k in range(min(len(x), len(y))) if x[k] != y[k]), min(len(x), len(y)))
                diffs.append(f"step {i} {label}: first difference at {at} of {len(x)}/{len(y)} chars:\n"
                             f"    direct : ...{x[max(0, at - 80):at + 160]}\n    gateway: ...{y[max(0, at - 80):at + 160]}")
    finally:
        direct.close()
        shell(ssh, f"rm -rf {SCRATCH}")
    return diffs


def main():
    chosen = sys.argv[1:] or list(MACHINES)
    unknown = [m for m in chosen if m not in MACHINES]
    if unknown: raise SystemExit(f"unknown machine {unknown}; choose from {list(MACHINES)}")
    gw = Gateway()
    failed = False
    try:
        for machine in chosen:
            try:
                diffs = check(machine, gw)
            except Exception as e:  # report and go on with the next machine
                print(f"{machine}: NOT RUN {type(e).__name__}: {str(e)[:200]}"); failed = True; continue
            print(f"{machine}: {'MATCH' if not diffs else 'DIFFERENT'} ({len(SCENARIO) + 1} steps, tools compared)")
            for d in diffs: print("  " + d)
            failed |= bool(diffs)
    finally:
        print("grant revoked:", gw.revoke())
    print("known differences, not checked here:\n  - " + "\n  - ".join(KNOWN))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()

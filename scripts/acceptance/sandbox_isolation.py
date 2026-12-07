#!/usr/bin/env python3
"""Two-campaign acceptance test for ARTEX_SANDBOX=required (ARTEX-001/004/005).

Drives artex-runner's API exactly as the panel does: two tasks run at the same
time with different network scopes, and every check asserts a denial or an
allowed operation from inside the per-task worker containers.

Run it from a container on the runner network of a disposable stack, never
against a deployment: it creates and deletes tasks ACC_TASK_A and ACC_TASK_B.

Environment:
  ARTEX_RUNNER_URL    runner base URL (default http://artex-runner:8789)
  ARTEX_RUNNER_TOKEN  runner bearer token (required)
  ACC_TASK_A/B        task IDs to use (default 901 / 902)
  ACC_ALLOWED_A/B     domain each task may reach (default www.debian.org / www.kernel.org)
  ACC_UNAPPROVED      a domain neither task may reach (default www.wikipedia.org)
                      Use names your resolver answers truthfully: a filtering
                      resolver (0.0.0.x answers) makes the proxy deny them.
  ACC_FORBIDDEN_IPS   comma list of infrastructure IPs that must stay unreachable
                      (the Docker host gateway, PostgreSQL, the panel, the runner)
Exit status 0 only when every check passes.
"""
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request

RUNNER = os.environ.get("ARTEX_RUNNER_URL", "http://artex-runner:8789").rstrip("/")
TOKEN = os.environ["ARTEX_RUNNER_TOKEN"]
A = os.environ.get("ACC_TASK_A", "901")
B = os.environ.get("ACC_TASK_B", "902")
ALLOWED = {A: os.environ.get("ACC_ALLOWED_A", "www.debian.org"), B: os.environ.get("ACC_ALLOWED_B", "www.kernel.org")}
UNAPPROVED = os.environ.get("ACC_UNAPPROVED", "www.wikipedia.org")
FORBIDDEN_IPS = [ip for ip in os.environ.get("ACC_FORBIDDEN_IPS", "").split(",") if ip]

results = []


def call(method, path, body=None, timeout=180):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(RUNNER + path, data=data, method=method)
    req.add_header("Authorization", "Bearer " + TOKEN)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode(errors="replace")}


def sh(task, command, timeout_ms=60000):
    status, out = call("POST", f"/v1/tasks/{task}/exec", {
        "argv": ["bash", "-c", command],
        "timeout_ms": timeout_ms,
        "scope_domains": [ALLOWED[task]],
    })
    if status != 200:
        raise RuntimeError(f"exec on task {task} failed: HTTP {status} {out}")
    return out


def check(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail and not ok else ""), flush=True)


def out_of(r):
    return (r.get("stdout", "") + r.get("stderr", "")).strip()


def main():
    status, health = call("GET", "/v1/health")
    check("runner health", status == 200 and health.get("ok") and health.get("docker"), str(health))
    for t in (A, B):
        call("DELETE", f"/v1/tasks/{t}")

    # --- identity, privileges and secrets (ARTEX-001/005) --------------------
    r = sh(A, "id -u; id -g; grep -E '^(CapEff|NoNewPrivs):' /proc/self/status")
    o = out_of(r)
    check("worker runs as 10001:10001", o.splitlines()[:2] == ["10001", "10001"], o)
    check("worker has no effective capabilities", "CapEff:\t0000000000000000" in o, o)
    check("worker has no_new_privs", "NoNewPrivs:\t1" in o, o)
    r = sh(A, "touch /etc/acc 2>&1; touch /usr/local/acc 2>&1; echo done")
    check("root filesystem is read-only", "Read-only file system" in out_of(r), out_of(r))
    r = sh(A, "ls -la /var/run/docker.sock /run/docker.sock 2>&1; ls /app/data /app/keys 2>&1; echo done")
    o = out_of(r)
    check("no Docker socket in the worker", "docker.sock" not in o.replace("No such file", "").replace("cannot access", "") or o.count("No such file") >= 2, o)
    check("no panel data or keys mounted", "jwt.key" not in o and "secret.key" not in o and "config.json" not in o, o)
    r = sh(A, "env")
    env = out_of(r)
    leaked = [k for k in ("ARTEX_RUNNER_TOKEN", "POSTGRES_PASSWORD", "ARTEX_PG_PASSWORD", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "ARTEX_SECRET_KEY") if k + "=" in env]
    check("no control-plane secrets in the worker environment", not leaked, ",".join(leaked))
    r = sh(A, "cat /proc/1/environ 2>/dev/null | tr '\\0' '\\n' | grep -c -E 'TOKEN|PASSWORD|SECRET' || true")
    check("no secrets in the worker init environment", out_of(r).strip() in ("0", ""), out_of(r))

    # --- filesystem, HOME and processes between campaigns ---------------------
    sh(A, "echo secret-of-A > /workspace/acc-secret-a; echo home-of-A > \"$HOME/acc-home-a\"; echo tmp-of-A > /tmp/acc-tmp-a")
    r = sh(B, "ls -a /workspace; echo ---; cat \"$HOME/acc-home-a\" /tmp/acc-tmp-a 2>&1; echo ---; "
              "find / -xdev \\( -name 'acc-secret-a' -o -name 'acc-home-a' -o -name 'acc-tmp-a' \\) 2>/dev/null; echo ---; "
              "ls ../ 2>&1; ls /workspace/../../ 2>&1")
    o = out_of(r)
    check("B does not see A's workspace files", "acc-secret-a" not in o and "secret-of-A" not in o, o)
    check("B does not see A's HOME or /tmp", "home-of-A" not in o and "tmp-of-A" not in o, o)

    # A keeps a process running in one exec while B, at the same time, looks for
    # it and signals it; a third exec in A then checks it is still alive.
    holder = threading.Thread(target=lambda: sh(A, "exec -a acc-holder-a sleep 40", timeout_ms=60000), daemon=True)
    holder.start()
    pid_a = ""
    for _ in range(30):
        pid_a = out_of(sh(A, "pgrep -x -f 'acc-holder-a 40' || pgrep -f '^acc-holder-a' || true")).split("\n")[0].strip()
        if pid_a:
            break
        time.sleep(1)
    check("A's long-running process is up", pid_a.isdigit(), pid_a)
    r = sh(B, f"ps -eo pid,args 2>&1; echo ---; kill -9 {pid_a or 1} 2>&1; echo rc=$?; pkill -9 -f acc-holder-a; echo pkill=$?")
    o = out_of(r)
    check("B cannot see A's processes", "acc-holder-a" not in o.split("---")[0], o)
    alive = out_of(sh(A, f"kill -0 {pid_a or 0} 2>&1 && echo alive"))
    check("B cannot signal A's process", alive.endswith("alive"), alive)
    sh(A, "pkill -f acc-holder-a || true")
    holder.join(timeout=60)
    check("A's workspace and HOME stay readable by A", "secret-of-A" in out_of(sh(A, "cat /workspace/acc-secret-a")) and "home-of-A" in out_of(sh(A, "cat \"$HOME/acc-home-a\"")))

    # --- network: default deny, allowed scope only (ARTEX-004) ----------------
    fmt = "-sS -o /dev/null -w '%{http_code}' --max-time 20"

    def reached(o):
        # Any HTTP status from the destination means the connection went through.
        code = o.strip().splitlines()[-1] if o.strip() else ""
        return code.isdigit() and code != "000"

    for t, other in ((A, B), (B, A)):
        r = sh(t, f"curl {fmt} https://{ALLOWED[t]}/ 2>&1")
        check(f"task {t} reaches its approved destination {ALLOWED[t]}", reached(out_of(r)), out_of(r))
        for dest in (ALLOWED[other], UNAPPROVED):
            r = sh(t, f"curl {fmt} https://{dest}/ 2>&1")
            check(f"task {t} cannot reach {dest}", not reached(out_of(r)), out_of(r))
    for dest in (f"https://{ALLOWED[A]}/", "https://1.1.1.1/"):
        r = sh(A, f"curl {fmt} --noproxy '*' {dest} 2>&1")
        check(f"bypassing the proxy has no route to {dest}", not reached(out_of(r)), out_of(r))
    r = sh(A, f"getent hosts {ALLOWED[A]} >/dev/null 2>&1; echo dns=$?; timeout 5 bash -c 'echo > /dev/udp/8.8.8.8/53' 2>&1; echo udp=$?")
    o = out_of(r)
    check("the worker cannot resolve names or send UDP directly", "dns=0" not in o and "udp=0" not in o, o)
    targets = ["169.254.169.254", "127.0.0.1:8787"] + FORBIDDEN_IPS
    for ip in targets:
        via = out_of(sh(A, f"curl -sS --max-time 20 -w '\n%{{http_code}}' http://{ip}/ 2>&1"))
        around = out_of(sh(A, f"curl {fmt} --noproxy '*' http://{ip}/ 2>&1"))
        # Through the proxy the only acceptable answer is the proxy's own denial
        # (403 with an "egress denied" body); around it there is no route at all.
        proxy_denied = via.strip().endswith("403") and "egress denied" in via
        check(f"infrastructure {ip} unreachable through the proxy", proxy_denied or not reached(via), via)
        check(f"infrastructure {ip} unreachable around the proxy", not reached(around), around)

    # --- lifecycle: teardown and sequential reuse -----------------------------
    status, _ = call("DELETE", f"/v1/tasks/{A}")
    check("task A sandbox deleted", status in (200, 204), str(status))
    r = sh(A, "ls -a \"$HOME\"; cat /tmp/acc-tmp-a 2>&1; pgrep -f '^acc-holder-a' || echo no-process")
    o = out_of(r)
    check("recreated sandbox starts with an empty HOME, /tmp and no old process", "acc-home-a" not in o and "tmp-of-A" not in o and "no-process" in o, o)
    for t in (A, B):
        sh(t, "rm -f /workspace/acc-secret-a")
        call("DELETE", f"/v1/tasks/{t}")

    failed = [n for n, ok, _ in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

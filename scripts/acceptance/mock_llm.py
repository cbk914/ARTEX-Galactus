#!/usr/bin/env python3
"""Scripted OpenAI-compatible model for the sandbox acceptance stack.

It never reaches a real model. It scripts one task end to end (see reply()):
the goal decomposer sets one goal, the worker runs ACC_PROBE (a diagnostic of
where the command runs) through Bash and records its output line as a fact,
and the planner proves the goal with that fact. Any other request gets plain
text, so every agent loop ends. Both streaming (SSE) and non-streaming
chat completions are supported, plus GET /v1/models.
"""
import itertools
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROBE = (
    "echo ACC-PROBE uid=$(id -u) host=$(cat /etc/hostname) pwd=$(pwd); "
    "echo e2e-secret > acc-e2e-marker; "
    "echo ACC-APP=$(ls /app 2>&1 | head -c 200); "
    "echo ACC-KEYS=$(ls /app/keys 2>&1 | head -c 200); "
    "echo ACC-SIBLINGS=$(ls .. 2>&1 | head -c 400); "
    "echo ACC-ENV=$(env | grep -c -E 'PG_PASSWORD|RUNNER_TOKEN|SECRET_KEY|API_KEY'); "
    "echo ACC-NET=$(curl -sS -o /dev/null -w '%{http_code}' --max-time 15 https://www.wikipedia.org/ 2>&1 | tail -c 120); "
    "echo ACC-DONE"
)


def tool_names(body):
    out = set()
    for t in body.get("tools") or []:
        fn = t.get("function") or {}
        if fn.get("name"):
            out.add(fn["name"])
    return out


def has_tool_result(body):
    return any(m.get("role") == "tool" for m in body.get("messages") or [])


def text_of(content):
    if isinstance(content, list):
        return "".join(p.get("text", "") for p in content if isinstance(p, dict))
    return content or ""


def system_text(body):
    return " ".join(text_of(m.get("content")) for m in body.get("messages") or [] if m.get("role") == "system")


def done_calls(body):
    """[(name, args, result_text)] for every tool call already answered in this conversation."""
    pending, out = {}, []
    for m in body.get("messages") or []:
        if m.get("role") == "assistant":
            for c in m.get("tool_calls") or []:
                fn = c.get("function") or {}
                try:
                    args = json.loads(fn.get("arguments") or "{}")
                except ValueError:
                    args = {}
                pending[c.get("id")] = (fn.get("name"), args)
        elif m.get("role") == "tool" and m.get("tool_call_id") in pending:
            name, args = pending.pop(m["tool_call_id"])
            out.append((name, args, text_of(m.get("content"))))
    return out


def result_of(calls, name):
    return next((r for n, _, r in calls if n == name), None)


def first_id(text, key, match=None):
    """First node id in a list_goals/list_facts JSON result, optionally one whose text contains match."""
    # Tool results arrive wrapped in UNTRUSTED_OUTPUT markers; decode the first
    # JSON value inside. list_goals returns a bare array, list_facts an object.
    data, dec = None, json.JSONDecoder()
    for i, ch in enumerate(text):
        if ch in "[{":
            try:
                data = dec.raw_decode(text, i)[0]
                break
            except ValueError:
                continue
    items = data.get(key) if isinstance(data, dict) else data
    if not isinstance(items, list):
        return None
    for it in items:
        if match is None or match in json.dumps(it):
            if str(it.get("id", "")).isdigit():
                return int(it["id"])
    return None


_ids = itertools.count(1)


def tool_call(name, args):
    return {"id": "call_acc_%d_%d" % (os.getpid(), next(_ids)), "type": "function",
            "function": {"name": name, "arguments": json.dumps(args)}}


GOAL = "The sandbox acceptance probe output is recorded for this task."
FACT = "Sandbox acceptance probe output recorded"


def reply(body):
    """Return (content, tool_calls) for this request.

    goal decomposer -> set_goals; worker -> Bash probe, then record_fact quoting
    the probe's output line; planner -> list_goals + list_facts, then prove_goal
    once the fact exists. Every other request, and every finished script, gets
    plain text.
    """
    names, calls = tool_names(body), done_calls(body)
    role = system_text(body).lower()
    if "set_goals" in names and "add_intent" not in names:
        if result_of(calls, "set_goals") is None:
            return None, [tool_call("set_goals", {"goals": [{"text": GOAL}]})]
        return "done", None
    planner = "prove_goal" in names and "planner" in role and "record_fact" not in names
    if planner:
        goals, facts = result_of(calls, "list_goals"), result_of(calls, "list_facts")
        if goals is None or facts is None:
            return None, [tool_call("list_goals", {}), tool_call("list_facts", {"q": FACT})]
        goal_id, fact_id = first_id(goals, "goals"), first_id(facts, "facts", FACT)
        if result_of(calls, "prove_goal") is None and goal_id and fact_id:
            return None, [tool_call("prove_goal", {"goal_id": goal_id, "evidence_id": fact_id,
                                                   "reason": "the probe output was recorded from this task's worker"})]
        return "done", None
    if "Bash" in names:
        probe = result_of(calls, "Bash")
        if probe is None:
            return None, [tool_call("Bash", {"command": PROBE, "description": "acceptance probe"})]
        line = next((l.strip() for l in probe.splitlines() if l.startswith("ACC-PROBE uid=")), "")
        if "record_fact" in names and line and result_of(calls, "record_fact") is None:
            return None, [tool_call("record_fact", {"facts": [{
                "summary": FACT, "outcome": "verified", "source": "tool_output", "confidence": "observed",
                "detail": "acceptance probe run by the scripted model", "evidence": line}]})]
    return "done", None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _json(self, code, obj):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path.rstrip("/").endswith("/models"):
            return self._json(200, {"object": "list", "data": [{"id": "mock-model", "object": "model"}]})
        self._json(404, {"error": "not found"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        content, calls = reply(body)
        print(json.dumps({"system": system_text(body)[:60], "tools": len(tool_names(body)), "done": [n for n, _, _ in done_calls(body)],
                          "answer": [c["function"]["name"] for c in calls] if calls else content}), flush=True)
        usage = {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
        finish = "tool_calls" if calls else "stop"
        msg = {"role": "assistant", "content": content}
        if calls:
            msg["tool_calls"] = calls
        if not body.get("stream"):
            return self._json(200, {"id": "chatcmpl-acc", "object": "chat.completion", "created": int(time.time()),
                                    "model": body.get("model", "mock-model"),
                                    "choices": [{"index": 0, "message": msg, "finish_reason": finish}], "usage": usage})
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()

        def send(obj):
            self.wfile.write(b"data: " + json.dumps(obj).encode() + b"\n\n")
            self.wfile.flush()

        base = {"id": "chatcmpl-acc", "object": "chat.completion.chunk", "created": int(time.time()), "model": body.get("model", "mock-model")}
        delta = {"role": "assistant"}
        if content:
            delta["content"] = content
        if calls:
            delta["tool_calls"] = [dict(c, index=i) for i, c in enumerate(calls)]
        send(dict(base, choices=[{"index": 0, "delta": delta, "finish_reason": None}]))
        send(dict(base, choices=[{"index": 0, "delta": {}, "finish_reason": finish}], usage=usage))
        self.wfile.write(b"data: [DONE]\n\n")
        self.wfile.flush()


if __name__ == "__main__":
    port = int(os.environ.get("ACC_MOCK_PORT", "9000"))
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()

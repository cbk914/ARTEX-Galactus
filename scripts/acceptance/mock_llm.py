#!/usr/bin/env python3
"""Scripted OpenAI-compatible model for the sandbox acceptance stack.

It never reaches a real model. For a request whose tool list offers Bash and
whose conversation has no Bash result yet, it answers with one Bash tool call
running ACC_PROBE (a diagnostic of where the command runs). The goal decomposer
(set_goals offered, no add_intent) gets one set_goals call. Once a tool result
is in the conversation, or when Bash is not offered, it answers with plain text,
so every agent loop ends after one turn. Both streaming (SSE) and non-streaming
chat completions are supported, plus GET /v1/models.
"""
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


def tool_call(name, args):
    return {"id": "call_acc_%d" % int(time.time() * 1000000), "type": "function",
            "function": {"name": name, "arguments": json.dumps(args)}}


def reply(body):
    """Return (content, tool_calls) for this request."""
    names = tool_names(body)
    if has_tool_result(body):
        return "done", None
    if "Bash" in names:
        return None, [tool_call("Bash", {"command": PROBE, "description": "acceptance probe"})]
    # The goal decomposer must submit set_goals; a task fails without a goal.
    if "set_goals" in names and "add_intent" not in names:
        return None, [tool_call("set_goals", {"goals": [{"text": "The sandbox acceptance probe output is recorded for this task."}]})]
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
        print(json.dumps({"tools": sorted(tool_names(body)), "tool_result": has_tool_result(body), "answer": "Bash" if calls else content}), flush=True)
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

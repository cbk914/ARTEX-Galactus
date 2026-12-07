# Sandbox acceptance (ARTEX_SANDBOX=required)

These scripts check the per-task campaign boundary (ARTEX-001/004/005) on a
**disposable** stack. They create and delete tasks, and the compose overlay
replaces the configured LLM with a scripted one, so never point them at a
deployment.

| File | What it does |
|---|---|
| `sandbox_isolation.py` | Drives `artex-runner`'s API the way the panel does: two tasks with different network scopes, concurrently, with checks on identity, privileges, secrets, filesystem, HOME, `/tmp`, processes, egress and teardown. Exits 0 only when every check passes. |
| `mock_llm.py` | Scripted OpenAI-compatible model that drives one task end to end: the goal decomposer sets one goal, the worker runs one probe command (`ACC-PROBE` … `ACC-DONE`) through `Bash` and records its output line as a `tool_output` fact, and the planner proves the goal with that fact (`list_goals`, `list_facts`, `prove_goal`). It logs one JSON line per request. |
| `docker-compose.acceptance.yml` | Overlay that adds the mock (`acc-mock`) and points the panel at it. |

## Use a separate Docker engine

Run the stack on an engine that runs nothing else, for example Docker-in-Docker:

```sh
docker run -d --privileged --name artex-acc-dind -v artex-acc-dind-data:/var/lib/docker docker:dind
```

Copy the repository into it, build the images inside it (`docker compose build`
with `docker-compose.yml` and `docker-compose.sandbox.yml`), write a `.env`
with synthetic secrets and `ARTEX_SANDBOX=required`, then start:

```sh
docker compose -p acc -f docker-compose.yml -f scripts/acceptance/docker-compose.acceptance.yml up -d
```

To share an engine with another stack anyway, give this stack's runner its own
`ARTEX_RUNNER_INSTANCE` (see `docs/SANDBOX.md`), or the two runners take over
each other's sandboxes.

## Runner-level test

From a container on the runner network:

```sh
docker run --rm --network acc_runner-net --entrypoint python3 \
  -e ARTEX_RUNNER_TOKEN="$RUNNER_TOKEN" \
  -e ACC_FORBIDDEN_IPS=<docker gateway>,<postgres>,<panel>,<runner> \
  -v "$PWD/scripts/acceptance:/t:ro" artex:local /t/sandbox_isolation.py
```

Pick `ACC_ALLOWED_A/B` and `ACC_UNAPPROVED` from names your resolver answers
truthfully. A filtering resolver that answers `0.0.0.x` makes the proxy deny
even the allowed name.

## Panel end-to-end

1. Initialise the panel (`POST /api/auth/init` with the setup token from the
   log) and log in.
2. `GET /api/health` with the token must report
   `"isolation":{"mode":"isolated","campaign_boundary":"per_task"}`.
3. Create two tasks (`POST /api/tasks`, `seed_first_intent: true`, a goal that
   starts with `[targetless]`). Each task must get its own `artex-worker-<id>`
   and `artex-egress-<id>`. Its transcript (`data/transcripts/exp<id>-worker-*.jsonl`)
   must show the probe running as uid 10001 in `/workspace/i<n>`, with no
   `/app`, no keys, only its own run directory, `ACC-ENV=0` and the unapproved
   request denied (`403`). The worker records one fact with
   `recorded_activity` provenance, the planner logs "judged all goals met"
   and the task ends `done`.
4. Create a standalone conversation (`POST /api/conversations` with an agent
   key such as `pentest`) and send a message. Its Bash call must be refused
   ("no sandbox execution context"), and no new worker may appear.
5. Delete the tasks (`DELETE /api/tasks/<id>`): their worker and egress-proxy
   containers must be gone.

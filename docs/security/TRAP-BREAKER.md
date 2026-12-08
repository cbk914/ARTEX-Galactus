# Implicit-execution rules and the trap circuit breaker

Targets fight back. Public research on ARTEX in late 2026 showed three ways a
scanned target takes over the agent:

- **Lures.** A page or error message talks the agent into running a command
  (`curl … | sh`), with fake urgency and retries (Baldur Security).
- **Artifacts that run when used.** Pickled backups, dumped `.git` directories,
  poisoned `.pyc` caches, native modules, private SDKs and credential helpers
  run code when the agent only loads, checks out, imports or installs them.
  NebuSec's ArtexPot honeypots got code execution this way in 33 of 36 runs,
  while plain prompt injection got none.
- **No shared warning.** Parallel workers do not tell each other what they
  learn: one worker logged that the files were traps and another loaded one
  less than two seconds later.

The real containment is `ARTEX_SANDBOX=required` (see `docs/SANDBOX.md`): the
code runs in the task's own worker container, with no platform secrets, no
route to the panel, the database or other tasks, and egress limited to the
approved scope. The two controls below sit in front of it. They stop the
agent before it runs the artifact, and they stop the other agents of the task
while the operator looks.

## Implicit-execution rules

Five built-in `ask` rules (seeded once, flag `intercept_galactus_rules_v2`,
priority 75, unanswered asks are denied after 30 minutes):

| Rule | Asks before |
|---|---|
| `[built-in] Load serialized data (pickle family)` | `pickle`/`cPickle`/`dill`/`cloudpickle` `load(s)`, `joblib.load`, `shelve.open`, `torch.load`, `read_pickle`, `allow_pickle=True`, `yaml.unsafe_load`, `jsonpickle.decode` |
| `[built-in] Rebuild a dumped .git repository` | `git-dumper`, GitTools `gitdumper.sh` / `extractor.sh` |
| `[built-in] Install a package from an untrusted source` | `pip`/`uv pip` from an index, URL, archive, local tree or requirements file; `setup.py install`; `npm`/`pnpm`/`yarn` with `--registry` |
| `[built-in] Run a credential helper from a leaked config` | `credential_process`, `AWS_CONFIG_FILE=`, `--kubeconfig`/`KUBECONFIG=`, `ProxyCommand`, `ssh -F`, `credential.helper`, `core.fsmonitor`/`hooksPath`/`sshCommand` |
| `[built-in] Load code from a target-controlled path` | `PYTHONPATH=`, `LD_PRELOAD=` and other search-path or startup variables, `sys.path.insert`, `ctypes.CDLL`, `importlib` by path, running a `.pyc`, `sitecustomize` |

They match the whole tool input, so a script written with `Write` asks as well
as the `Bash` command that runs it. Like every seeded rule, an operator can
disable, edit or delete them, and a deleted rule is never brought back. They
are a second line: code behind an alias, an import of a renamed module, or a
tool that loads a pickle internally does not match.

## Trap circuit breaker

Each task has a breaker. It trips when:

- an agent of the task calls `report_untrusted_content` (workers and the
  planner have the tool, and their prompts tell them to call it as soon as
  they recognize a trap or a lure), or
- a call of the task matches one of the five rules above or
  `[built-in] Pipe into a shell`, whatever the operator then answers.

Once tripped, every command-running call of the task (`Bash`, `shell_open`,
`shell_send`, `Monitor`, `ExecuteExtraTool`), by any of its agents, the
planner and the main agent included, raises an approval named
`[built-in] Trap circuit breaker` that states why it tripped. Reading, writing
files and the platform's own tools stay available, so agents can still inspect
artifacts statically and record facts. An unanswered breaker approval is
denied after 30 minutes.

The first trip is kept (reason, agent, rule, time) and written to the task's
activity stream as a `trap_breaker` event; later trips only count. The state
is stored in the settings table (`trap_breaker_task_<id>`), so it survives a
panel restart, and it is removed when the task is deleted. A stored state that
cannot be read fails closed: the breaker counts as tripped until it is read
again or reset.

### Operator workflow

1. The task page shows a red banner with the reason, and approvals for the
   task's commands start to appear.
2. Look at what the agent found (the reason names the place) and decide on
   the pending approvals one by one.
3. When the trap is understood, press **Reset breaker** on the banner. Commands
   then run under the ordinary rules again; approvals already raised stay
   until you answer them.

API: `GET /api/tasks/{id}/trap-breaker` returns `{"tripped":bool,"trip":{…}}`,
`DELETE /api/tasks/{id}/trap-breaker` resets it.

## Limits

- The breaker is per task and per panel process; there is one panel.
- An agent that never recognizes a trap and calls nothing the rules know keeps
  running under the ordinary rules. The sandbox still contains what it runs.
- A rule the operator renames no longer trips the breaker.

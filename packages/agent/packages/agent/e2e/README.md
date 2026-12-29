# Agent end-to-end tests

Run `pnpm test:e2e` in the agent package. The runner first checks both HTTP
protocols, then starts the same Vitest suite with the real adapter binaries.
Without a gateway credential it binds an ephemeral server to IPv4 loopback
and supplies a per-run credential to the child process. This exercises tools,
streaming, interruption, history and compaction without external model calls.
The fixture serves only the scenarios below. It cannot verify model quality.

Set `POSTHOG_CODE_E2E_GATEWAY_PERSONAL_API_KEY` and
`POSTHOG_CODE_E2E_GATEWAY_URL` to exercise a live gateway. A configured live
gateway never falls back to the fixture on failure.

The test host answers questions and approves tools, but declines plan implementation handoffs so tests do not start extra model turns.
The startup test waits for its Claude processes to exit before removing their temporary configuration.

## What it covers

Four suites. The two adapter-parametrized ones loop with `describe.skipIf` over
`["claude", "codex"]` (titles carry a `(claude)` / `(codex)` marker so
`-t "(codex)"` selects one arm across files); `compaction.e2e.test.ts` runs the
codex arm only, and `guard.e2e.test.ts` always runs:

`session-lifecycle.e2e.test.ts` — one shared golden turn plus focused scenarios:
- **newSession config options** — model / effort selectors are offered.
- **working turn** — `initialize → newSession → prompt` (read a file, edit a
  line, run a command): streamed assistant text, tool calls + a completed tool
  call, the exact usage signal, `stopReason: end_turn`, the real on-disk file
  edit, and (codex) the `_posthog/sdk_session` + `_posthog/turn_complete`
  ext-notifications.
- **setSessionConfigOption** — switching a config option is accepted + acked.
- **interrupt** — `cancel` during an in-flight (unbounded) turn yields `cancelled`.
- **resumeSession** — reconnect returns config options.
- **loadSession** — a fresh connection reattaches and the transcript replays
  (asserts the tool transcript replays, not just any update).

Codex-only (advertised codex capabilities; registered as skipped on the claude
arm so the gap is visible):
- **mode switch** → `current_mode_update`.
- **steering** — the host holds a question open while it submits a second prompt, which folds into the running turn via `turn/steer`.
- **list + fork** — `listSessions` finds the session; `forkSession` branches it.

The command/file approval `{decision}` round-trip is **not** covered here: codex
spawns under a `danger-full-access` sandbox and auto-approves, so it never sends
an approval request to assert on. That envelope is covered by unit tests instead.

`structured-output.e2e.test.ts` — `_meta.jsonSchema` + `onStructuredOutput`
delivers a parsed, schema-constrained object (the signals-pipeline contract).
Runs on the strong model (`E2E_*_STRONG_MODEL`); the cheapest models hang on
the constrained decode.

`compaction.e2e.test.ts` — codex only: a low `auto_compact_token_limit` plus a
big input blob trips auto-compaction, and the adapter must surface
`_posthog/compact_boundary`.

`guard.e2e.test.ts` — always runs: fails loudly when the token is missing (every
arm would self-skip) or the codex binary is absent despite a token, so the suite
can never skip itself green.

Assertions are structural lifecycle invariants + the deterministic file/JSON
side effects — never model prose — so they hold across adapters and cheap models.

## Structure

- `config.ts` — gateway/token/model resolution, per-adapter env wiring, skip logic.
- `driver.ts` — the in-process ACP host client (recording capture, auto-allow,
  real FS), `openConnection` / `openSession` helpers, the throwaway-repo helpers,
  and `waitFor`.
- `*.e2e.test.ts` — the scenarios.

## Running

The Desktop workflow runs the E2E job after the unit and Electron jobs. The
default Vitest configuration only includes `src/**`. Install the native Codex
binary via the desktop app's download script before running these tests.

```bash
# From packages/agent/packages/agent
bash e2e/run-e2e.sh
bash e2e/run-e2e.sh -t "(codex)"
```

## Configuration (env)

| Var | Default | Notes |
| --- | --- | --- |
| `POSTHOG_CODE_E2E_GATEWAY_PERSONAL_API_KEY` | — | For a live run use a `phs_` key, or a `phe_` dev token from `hogli gateway:token`. Requests carry `X-PostHog-Product: ci`. Without it, the local gateway runs. |
| `POSTHOG_CODE_E2E_GATEWAY_URL` | `http://localhost:8080` | ai-gateway base (codex appends `/v1`). |
| `POSTHOG_CODE_E2E_CLAUDE_MODEL` | `claude-haiku-4-5` | Override if the gateway serves a different cheap Claude id. |
| `POSTHOG_CODE_E2E_CODEX_MODEL` | `gpt-5-mini` | Cheapest codex id the local gateway serves; override if needed. |
| `POSTHOG_CODE_E2E_CLAUDE_STRONG_MODEL` | `claude-sonnet-5-5` | Stronger Claude id for tests the cheap model can't handle (structured output). |
| `POSTHOG_CODE_E2E_CODEX_STRONG_MODEL` | `gpt-5.5` | Stronger codex id for the same tests. |
| `E2E_DEBUG` | — | `1` for verbose adapter logging. |

If a default model isn't served by your gateway, the turn fails loudly (never a
false green) — set the matching `E2E_*_MODEL`.

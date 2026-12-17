# FACTORY.md — a four-seat dark factory, and what it cost

## The factory

Four seats in one BAND room, assembly-line handoffs by @mention. Mandates are
generic (see `mandates/`); all task detail went in the stage dispatch pasted
into the room. No seat was given the next stage's spec before the previous
stage closed.

| Seat | Owns | Rejects when |
|---|---|---|
| Lead | stage order, task board, done-evidence, final report | a handoff has no committed revision or no verifier verdict |
| Implementer | one scoped work item at a time, minimal change, commits | — (produces the work) |
| Verifier | independent re-check from a clean state, PASS/FAIL with per-check evidence | any check fails, or evidence cannot be reproduced |
| Editor | stranger-readable `RUN.md` handover after verifier PASS | the handover does not match the verified revision |

Flow per stage: the human dispatched exactly one message — the stage spec,
the target folder, and the rule that the previous folder stays untouched.
The lead split it into board tasks, the implementer built and committed, the
verifier re-checked independently (fresh container builds, its own probes),
failures went back through the room as new tasks, and only after a verifier
PASS did the editor finalize `RUN.md` and the lead post the final report
naming the committed revision. The human then dispatched the next stage the
same way. That dispatch was the only intended human input per stage.

## What actually happened (the room log shows all of it)

The run needed three generations of seats in the same room, because free
model quotas kept ending mid-stage. This is disclosed, not hidden:

1. **Codex seats** (lead / implementer / verifier / editor, model
   `gpt-6-luna`) started stage 1 on 15 Dec 2026 22:01 WIB (UTC+7). They hit
   the account usage limit twice; the second reset was 14 Jan 2027, after the
   submission deadline, so that generation could not finish the run. Stage 1
   was left with one known defect: concurrent advisory writes timing out
   (17/50 succeeded).
2. **Antigravity seats** (lead2 / implementer2 / verifier2 / editor2, model
   `gemini-4-hydrogen-high`, via a small ACP wrapper) picked stage 1 up the
   same night, committed the performance fix, then exhausted the weekly
   quota (reset 23 Dec 2026) before the verifier verdict.
3. **OpenCode seats** (lead3 / implementer3 / verifier3 / editor3, free
   models) finished stage 1 and built stages 2-4. Final models:
   lead3 `subq-savant-1.4-free`, implementer3 `iceman-free`,
   verifier3 `nemotron-3.5-lightning-free`, editor3 `flint-v1.1-free`.
   Free-model rate limits hit individual seats several times; the recovery
   was to move the affected seat to a different free model that was still
   answering, restart that seat, and post one minimal state note (stage,
   current commit, board state — no design direction) so the lead could
   re-dispatch the pending task. Model changes are recorded in the mandate
   files as the model each seat finished on; earlier models per seat are
   visible in the room log's session records.

Human interventions beyond the four stage dispatches, all infrastructure,
all visible in the room: granting the seats file access outside their own
working directories (the result repo lives outside them), approving one
pending cleanup permission that blocked stage 1 for over two hours, creating
the replacement seat generations above, the model swaps and restarts, and
minimal state notes after each recovery. No code under `stage-N/` was
written or edited by the human, and no design, verdict or debugging hint was
sent into the room.

## How bad work was caught

The verifier seat is the factory's quality gate, and it earned its keep:

- Stage 1: verifier FAIL on a broken HTTP handler dispatch, then FAIL again
  on concurrent-write timeouts (17/50). Both went back as fix tasks; the
  re-check passed 36/36 including 50 concurrent writes in 0.112 s.
- Stage 3: verifier FAIL at 153/154 — reading exposures `as_of` an earlier
  day returned 500 after importing a stage-1 export. Fixed, re-verified
  154/154 from a fresh no-cache container build.
- Stage 4: verifier FAIL on the 1-second budget for `POST /plans`
  (day 14, slots 18). The first budget fix passed the budget (~2 ms) but
  regressed closing logic; the verifier classified it as a regression
  against the earlier revision, the first regression fix did not resolve
  it, and the second fix was independently re-verified: 12/12 samples,
  `POST /plans` ~41 ms, full stage-1..4 harness PASS, plan output identical
  to the pre-regression revision.

## Measured time and cost

- Wall clock, submitted run: 15 Dec 2026 22:01 WIB (stage-1 dispatch) to
  17 Dec 2026 14:43 WIB (lead3 stage-4 final report) — about 40.7 hours,
  including roughly 18 hours where no seat could run because of the Codex
  and Antigravity quota walls above. Stage finals: stage 1, 17 Dec 00:52
  WIB; stage 2, 17 Dec 05:04 WIB; stage 3, 17 Dec 08:53 WIB; stage 4,
  17 Dec 14:43 WIB.
- Money: $0. Every seat ran on a free tier or free model; no paid API, no
  subscription upgrade was bought when quotas ran out — the factory changed
  seats/models instead.
- Tokens: `usage.json` covers the Codex seats (the harness reads Codex and
  Claude Code logs). The OpenCode and Antigravity seats do not appear there;
  they ran the free models named above for the stage windows listed, at $0
  spend. Their per-turn context sizes are visible in `room.json`.

## Standing this factory up again

1. Create four seats in one BAND room (lead, implementer, verifier, editor),
   each with the mandate in `mandates/` as its owner instructions, file
   access to the result repository, and Docker access for the verifier.
2. Start from an empty result repository with a `stage-1/` folder.
3. Dispatch one stage spec to the lead only; let the board, handoffs and
   verifier verdicts happen in the room; dispatch the next stage only after
   the lead's final report names a committed, verifier-passed revision.
4. Expect free-model quotas to end mid-run: keep a second harness/model
   route ready, swap the affected seat, and re-dispatch with a state note
   only. A seat generation that cannot run is replaced, never steered.

Design choices and their costs: independent verification doubles the
checking work but caught a defect in three of four stages; one room for all
stages keeps the evidence in one log but makes the log long; free models
cost nothing and finished all four stages, at the price of quota walls,
model swaps, and the recovery notes described above.

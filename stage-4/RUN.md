# Exposure stage 4

Build and start the service from this directory (`stage-4/`, which contains `Dockerfile` and `server.py`):

```sh
docker build -t exposure-stage-4 .
docker run -d --name exposure-stage-4 -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage-4
```

Check readiness with `curl -i http://localhost:8080/health`; it returns HTTP 200 when ready.
The named `exposure-data` volume keeps accepted state and idempotent responses across
container restarts. The service uses only the Python standard library at run time and makes
no outbound requests.

Stop the container with `docker stop exposure-stage-4`.

Protected requests send `Authorization: Bearer <token>`. State-changing API requests require
an `Idempotency-Key` header. Test state reset and transfer use
`POST /_test/reset`, `GET /_test/export`, and `POST /_test/import`. `POST /_test/import` also accepts documents exported by the stage-1, stage-2 and stage-3 services.

## Revision and verification

- **Final stage-4 source revision (verified):** `daf2bd270d57be508285d1d402a6e6f9ddf2a239` (`daf2bd2`, branch `fix/plan-closing-regression-v2`). This is the stage-4 source commit verified by task #40; it contains only the `stage-4/server.py` cache-key fix for that verification.
- **Verification (task #40, Verifier3, independent): overall PASS for `daf2bd2`.**
  - Full stage-1..4 harness run at `daf2bd2` (clean detached worktree, fresh no-cache Docker build from `stage-4/Dockerfile`, fresh named volume, health 200): stages 1-2 PASS, stage 3 6/6 and stage 4 6/6 (sample tests), highest contiguous stage 4.
  - Stage 3 sample tests: 6/6 pass; stage 4 sample tests: 6/6 pass (including `test_a_small_quarter_with_revisions_adds_up`).
  - `POST /plans` with `{"day": 14, "slots": 18}`: ~41 ms (5-run average), within the 1 s budget.
  - Plan output and slot order identical to `7eb620a`.
  - One defect was found on `f7235aa` (stage 3 4/6, stage 4 5/6): the closing-logic error `day 5: 3 of 6 slots used while [{'deployment_id': 'd001', 'ecosystem': 'plain', 'package': 'lib001', 'version': '1.3.1'}] would close ADV-0007`.
  - It was fixed in `daf2bd2` (`stage-4/server.py` only): the `req_holds` range cache is keyed by the hashable range metadata instead of the unhashable requirement-range dict, and per-plan caches are reset at plan start.
  - Verifier3 rechecked that defect on `daf2bd2` (clean detached worktree, fresh no-cache Docker build from `stage-4/Dockerfile`, fresh named volume, health 200) and all 12 samples (6 stage-3, 6 stage-4) pass.
  - Evidence: task #40 (room task) and `/home/pojok/code/dark-factory/verifier3_stage4_results_daf2bd2.md` (local to this machine).
- **Known limits:** #36 (verifier2's independent run) is no longer needed; no remaining known limitation was reported by task #40 at `daf2bd2`.

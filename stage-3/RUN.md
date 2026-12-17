# Exposure stage 3

Build and start the service from this directory (`stage-3/`, which contains `Dockerfile` and `server.py`):

```sh
docker build -t exposure-stage-3 .
docker run -d --name exposure-stage-3 -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage-3
```

Check readiness with `curl -i http://localhost:8080/health`; it returns HTTP 200 when ready.
The named `exposure-data` volume keeps accepted state and idempotent responses across
container restarts. The service uses only the Python standard library at run time and makes
no outbound requests.

Stop the container with `docker stop exposure-stage-3`.

Protected requests send `Authorization: Bearer <token>`. State-changing API requests require
an `Idempotency-Key` header. Test state reset and transfer use
`POST /_test/reset`, `GET /_test/export`, and `POST /_test/import`. `POST /_test/import` also accepts documents exported by the stage-1 and stage-2 services.

## Revision and verification

- **Final stage-3 source revision (verified):** `ed6e3b896d3fb2bfadcf8b898921c516aea63cdc` (`ed6e3b8` on `main`). This is the stage-3 source commit verified by task #23; it contains only the stage-3 `server.py` fix for that verification.
- **Verification (task #23, Verifier3, independent): overall PASS for `ed6e3b8`, 154/154 checks.**
  - Full stage-3 matrix run at `ed6e3b8` (clean detached worktree, fresh no-cache Docker build from `stage-3/Dockerfile`, fresh named volume, health 200): stage-1 regressions (auth/errors/stale_time/idempotency/replay-before-stale/scans/exposures/summary/changes/token rotation/plan), ecosystems/version ordering and validation for plain/wren/heron/crane, same-version equivalence, yank shape + 409s + same-version-different-text, freeze 404 validation + idempotency + frozen-day exclusion, `/exposures` ecosystem filter + package ordering, stage-2 export/import round-trip, stage-3 requirements (release `requires` validation and echo, `[]` when absent; requirement semantics; top-level packages and `via`; requirement-aware plans (rule 3/4) and starting policy), `as_of` on `/exposures`, `/summary` and `/deployments/{id}`, stage-1 and stage-2 export/import round-trip (204, state + idempotency preserved, `as_of` floor enforced), `GET /dashboard` DOM regression, and the concurrency budget (50 concurrent `POST /releases` => 50/50 HTTP 201 in ~0.1s, budget 1s).
  - One defect was found on `aadc53a` (153/154 checks pass): after a stage-1 export is imported, `as_of` reads (`GET /exposures?as_of=2`, `GET /deployments/d1?as_of=2`) returned 500 because stage-1 imports stored bare package keys.
  - It was fixed in `ed6e3b8` (`stage-3/server.py` only): imported package keys are normalized to `ecosystem/package` form.
  - Verifier3 rechecked that defect on `ed6e3b8` (clean detached worktree, fresh no-cache Docker build, fresh named volume, health 200) and it passed: stage-1 export import => 204, state restored (summary day 2, 1 open exposure), `GET /exposures?as_of=2` and `GET /deployments/d1?as_of=2` => 200, `GET /exposures?as_of=3` => 422 (above the imported highest day), stage-2 import and round-trip unaffected.
- **Known limits:** none reported by task #23 at `ed6e3b8`.

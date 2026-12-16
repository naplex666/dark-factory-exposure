# Exposure stage 2

Build and start the service from this directory (`stage-2/`, which contains `Dockerfile` and `server.py`):

```sh
docker build -t exposure-stage-2 .
docker run -d --name exposure-stage-2 -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage-2
```

Check readiness with `curl -i http://localhost:8080/health`; it returns HTTP 200 when ready.
The named `exposure-data` volume keeps accepted state and idempotent responses across
container restarts. The service uses only the Python standard library at run time and makes
no outbound requests.

Stop the container with `docker stop exposure-stage-2`.

Protected requests send `Authorization: Bearer <token>`. State-changing API requests require
an `Idempotency-Key` header. Test state reset and transfer use `POST /_test/reset`,
`GET /_test/export`, and `POST /_test/import`. `POST /_test/import` also accepts a document
exported by the stage-1 service.

## Revision and verification

- **Final stage-2 source revision (verified):** `c2d9f31d73174e1e93fb105a4089fe0ebf3603c9` (`c2d9f31` on `main`). This is the stage-2 source commit verified by task #13; it contains only the stage-2 `server.py` fixes for that verification.
- **Verification (task #13, Verifier3, independent): overall PASS for `c2d9f31`.**
  - Full stage-2 matrix run on `f8f76b4` (clean detached worktree, fresh no-cache Docker build from `stage-2/Dockerfile`, fresh named volume, health 200): stage-1 regressions (auth/errors/stale_time/idempotency/replay-before-stale/scans/exposures/summary/changes/token rotation/plan), ecosystem version validation/ordering/same-version equivalence (including wren build-metadata equivalence), plan slot-sharing (spec example), yanks (shape/409s/replay/skip-yanked/scan-yanked-ok), freeze effects, `/exposures` ecosystem filter + package ordering, stage-2 export/import round-trip, persistence across `docker kill` + restart (state/idempotency/day), concurrency budget (50 concurrent `POST /releases` => 50/50 HTTP 201 in 0.131s, budget 1s), and dashboard DOM checks (all required `data-testid`s, pre-open hidden state, wrong-token error with no fleet shown, correct token values/order, ecosystem filter + refresh keeps token/filter, no external host references). Evidence: `v13-stage2-verification-f8f76b4.md` (room file id `461f64a5-6a11-49c4-a5c6-9387709547de`, artifact `art-11d486e3b7625f9d5d61797f`).
  - Four defects found on `f8f76b4` were fixed in `c2d9f31` (`stage-2/server.py` only): stage-1 export import acceptance (real stage-1 export, plain normalization, pre-export idempotency replay preserved), freeze 404 validation for unknown/other-team deployment, freeze idempotency-key reuse rejection on different body, and yank same-version-different-text lookup returning the release as released.
  - Verifier3 rechecked those four defects on `c2d9f31` (clean detached worktree, fresh no-cache Docker build, fresh named volume, health 200) and all passed; smoke confirmed stage-2 export/import round-trip still works. No regression was reported in the previously passing checks; the code delta between `f8f76b4` and `c2d9f31` was limited to those four fixes.
- **Known limits:** none reported by task #13 at `c2d9f31`.

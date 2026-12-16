# Exposure stage 1

Build and start the service from this directory:

```sh
docker build -t exposure-stage-1 .
docker run -d --name exposure-stage-1 -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage-1
```

Check readiness with `curl -i http://localhost:8080/health`; it returns HTTP 200 when ready.
The named `exposure-data` volume keeps accepted state and idempotent responses across
container restarts. The service uses only the Python standard library at run time and makes
no outbound requests.

Stop the container with `docker stop exposure-stage-1`.

Protected requests send `Authorization: Bearer <token>`. State-changing API requests require
an `Idempotency-Key` header. Test state reset and transfer use `POST /_test/reset`,
`GET /_test/export`, and `POST /_test/import`.

## Revision and verification

The implementation revision is `3360d48` (HEAD, verified at exact SHA `3360d489176b1b1b064fa0e7737256207c2922f4`).
All 36 independent full-spec verification checks passed at this revision (verifier3, see room
task #3). Checks covered:

**Static + Build:**
- `python3 -m py_compile server.py` — OK
- `git diff --check` — OK
- `docker build -t exposure-stage-1 .` — OK

**Runtime + API:**
- Container starts with `-e PORT=<port>` and volume mapping; `GET /health` → 200 within start window
- Auth: 401 (unknown token) / 403 (known token, wrong role)
- Feed releases: 201, 409 already_released, idempotent repeat returns 201 unchanged
- Advisory publish: 201 with `published_day` and `exploited_day` null
- Scanner scan opens exposure with correct `fix_by` per severity
- Team sees own exposures (404 for another team's deployment)
- Ops plan generates upgrade to a released closing version and 409 already_planned on repeat
- Summary risk math, stale_time 409, version validation 422, idempotency key reuse 409
- Reset/export/import endpoints return 204

**State reset and transfer use** `POST /_test/reset`, `GET /_test/export`, and `POST /_test/import`.

The named `exposure-data` volume keeps accepted state and idempotent responses across
container restarts. Source (`server.py`) and `Dockerfile` are unchanged from the verified revision.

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

The clean-room implementation revision was `2c1d10ebd7db793fd0106a9522bdf7bd08e172c4`.
For that revision, the implementer reported these checks as successful:

- `python3 -m py_compile server.py`
- `git diff --check`
- `docker build -t exposure-stage-1-cleanroom .`

These checks cover Python syntax, whitespace, and image construction. At handover, HTTP API
behavior had not yet been independently verified; see the room's stage-1 verification task
for its current review status.

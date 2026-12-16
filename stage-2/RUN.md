# Exposure stage 2

Build and start the service from this directory:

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
`GET /_test/export`, and `POST /_test/import`.

## Revision

The implementation revision is `3360d48` (HEAD, exact SHA `3360d489176b1b1b064fa0e7737256207c2922f4`).
Docker build and start instructions are reproduced below.

**State reset and transfer use** `POST /_test/reset`, `GET /_test/export`, and `POST /_test/import`.

The named `exposure-data` volume keeps accepted state and idempotent responses across
container restarts. Source (`server.py`) and `Dockerfile` are unchanged from the verified revision.

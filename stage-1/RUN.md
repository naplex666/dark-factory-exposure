# Exposure stage 1

Build and start the service from this directory:

```sh
docker build -t exposure-stage-1 .
docker run --rm -d --name exposure-stage-1 -p 8080:8080 -e PORT=8080 -v exposure-data:/data exposure-stage-1
```

The service is ready when `curl -i http://localhost:8080/health` returns HTTP 200. State is
stored in the `/data` volume and survives container restarts. The image needs no network
access while it runs.

Stop the service with:

```sh
docker stop exposure-stage-1
```

All other requests use JSON. Protected requests send `Authorization: Bearer <token>`.
State-changing operations require an `Idempotency-Key` header. The test reset and transfer
routes are `POST /_test/reset`, `GET /_test/export`, and `POST /_test/import`.

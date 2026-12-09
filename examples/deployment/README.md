# Deployment snippets

Copyable starting points — adapt paths, module names, hostnames, and
secrets to your app. The framework itself ships no server; these assume
uvicorn (see the framework README for the topology guidance).

| File | Use |
|---|---|
| `Dockerfile` | Container image for a Kind Knight app. SQLite lives in the `/data` volume; `/health` is the container healthcheck. |
| `docker-compose.yml` | App + Cloudflare Tunnel. App port published on loopback only; `cloudflared` uses host networking so it reaches the app at `127.0.0.1`, matching `TRUSTED_PROXIES=127.0.0.1,::1`. |
| `kind-knight.service` | Host-native systemd unit (loopback bind, `EnvironmentFile`, basic hardening). |
| `cloudflared-config.yml` | Locally-managed tunnel ingress example for the systemd/host setup. |

## Required environment (both setups)

```env
SESSION_SECRET=<long random value, at least 32 chars>
SESSION_COOKIE_SECURE=1
PUBLIC_BASE_URL=https://checklist.example.com
TRUSTED_PROXIES=127.0.0.1,::1
DATABASE_PATH=/data/app.db   # container; or a writable path on the host
```

Only the tunnel should be able to reach the app port. With a single
uvicorn worker (the default recommendation for SQLite apps) no
`--workers` flag is needed; see the framework README before scaling out.

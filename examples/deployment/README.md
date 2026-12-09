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

## `cloudflared` on a different host

The compose/system examples above put the tunnel on the same host as the
app (origin reachable only via loopback). If `cloudflared` runs elsewhere:

1. Bind the app to its private/LAN interface instead of loopback, and
   point the tunnel ingress at it, e.g.
   `service: http://10.0.3.15:8000`.
2. Trust that host specifically:
   `TRUSTED_PROXIES=10.0.3.20` (list each connector host if replicated).
   Prefer an exact, statically assigned IP over a broad CIDR — trusted
   peers may assert forwarded client IPs/protocols, so anything in a
   trusted range could spoof them.
3. Firewall the origin port so **only** the cloudflared host can connect
   (host firewall/security group), ideally over a private network/VPN.
   Generic ufw-shaped example (adapt to your firewall):

   ```bash
   ufw allow from 10.0.3.20 to any port 8000 proto tcp
   ufw deny 8000/tcp
   ```

4. Keep `SESSION_COOKIE_SECURE=1` and an explicit `PUBLIC_BASE_URL`; the
   visitor still reaches the app over HTTPS via Cloudflare — only the
   tunnel→origin hop is plain HTTP on the private network.

# cloudflared tunnel (docker host)

The `cloudflared` service is defined in the `home-apps` stack:
`docker/home-apps/docker-compose.yml` (deployed to `/opt/docker/home-apps/` on the `docker` host).
It is a remotely managed tunnel; ingress rules live in the Cloudflare Zero Trust dashboard.

- **Image**: pinned to `cloudflare/cloudflared:2026.10.7` (was `:latest`). Bump the tag on purpose.
- **Post-quantum**: `--post-quantum` makes the edge connection require X25519MLKEM768 (QUIC only).
  If the edge cannot negotiate it, cloudflared fails to connect rather than falling back.
- **Token**: `TUNNEL_TOKEN` is read from `/opt/docker/home-apps/.env` (mode 600, not in git).
  Warning: the Ansible `home-apps.env.j2` template does not yet write `TUNNEL_TOKEN`; running the
  `docker_apps` role would overwrite `.env` and drop it. Add it from Vault before running the role.

## Verify

```sh
docker logs cloudflared 2>&1 | grep -E 'post-quantum|curve preferences|Registered tunnel'
# expect: post-quantum:true, "curve preferences: [X25519MLKEM768 ...]", protocol=quic, 4 connections
curl -sI https://cchs.makerspace.hcbent.com   # 302 to Cloudflare Access login is normal
```

## Rollback

1. In `docker/home-apps/docker-compose.yml` remove `--post-quantum` from the cloudflared `command`.
2. Copy it to `/opt/docker/home-apps/` and run
   `docker compose up -d --no-deps cloudflared` there.
3. Re-run the verify steps (curve preferences will then also list CurveP256).

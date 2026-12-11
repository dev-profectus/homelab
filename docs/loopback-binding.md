# Loopback Binding for Reverse-Proxied Containers

Rule: any container that is reached **through Caddy** (Portainer, Open WebUI, Uptime Kuma, Beszel, internal dashboards) publishes its port on `127.0.0.1` only. Caddy is the single LAN/Tailscale entry point and enforces TLS plus its `remote_ip` allowlist.

## Why `ufw` is not enough

When Docker publishes a port it adds DNAT rules to the `nat` table (`DOCKER` chain) and accepts the forwarded traffic in the `filter` table's `FORWARD` path (`DOCKER-USER` → `DOCKER`). The packets never reach `ufw`'s `INPUT` rules, so:

```text
ports: ["9000:9000"]          # bound to 0.0.0.0 / [::]
ufw allow from <trusted-ip> to any port 9000
```

does **not** restrict anything: every host on the LAN can open `http://<server>:9000` and skip Caddy, TLS and the allowlist entirely. `ufw status` will still look correct.

## Compose pattern

```yaml
services:
  portainer:
    ports:
      - "127.0.0.1:9000:9000"     # Caddy -> reverse_proxy 127.0.0.1:9000
  open-webui:
    ports:
      - "127.0.0.1:3000:8080"
  internal-dashboard:
    ports:
      - "127.0.0.1:8095:8000"
```

If Caddy runs in the same Docker network, prefer no `ports:` at all and `reverse_proxy <service>:<port>`. Caddy itself (`network_mode: host`, `80/443`) is the only listener that should face the LAN, and it is filtered by `ufw` because host-network sockets do go through `INPUT`.

Services that genuinely need direct LAN exposure (e.g. DNS on `:53`) need explicit `DOCKER-USER` rules, not `ufw` rules.

## Verify

On the server:

```sh
sudo ss -tlnp | grep -E 'docker-proxy|:(9000|3000|8095)\b'
# expected: 127.0.0.1:9000 ... users:(("docker-proxy",...))
# red flag: 0.0.0.0:9000 or [::]:9000

docker ps --format '{{.Names}}\t{{.Ports}}' | grep -E '0\.0\.0\.0|:::'
# should list only services intentionally exposed to the LAN
```

From another LAN machine, `curl -m 3 http://<server>:9000` must fail (connection refused), while `https://<service>.<domain>` through Caddy keeps working.

After changing `ports:`, apply with `docker compose up -d` (the container is recreated with the new bindings).

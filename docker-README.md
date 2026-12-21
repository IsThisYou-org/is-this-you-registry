# is-this-you-registry

Account-free DNSSEC domain registry. The image is Alpine 3.24. The root filesystem is read-only. Persistent state is `/opt/data`.

Full documentation: <https://github.com/IsThisYou-org/is-this-you-registry>

## Image

`jamesstevens/is-this-you-registry`

## Quick start

Write `/opt/data/etc/config.yaml` before the first start. `parent_zones` and `vetted_providers` are required. The process refuses to start when either is missing.

```sh
docker run -d --name registry \
  --read-only \
  --shm-size=64m \
  --cap-add NET_BIND_SERVICE \
  -p 80:80 \
  -v registry-data:/opt/data \
  -v ./config.yaml:/opt/data/etc/config.yaml:ro \
  jamesstevens/is-this-you-registry
```

`/run` and `/tmp` are symlinks to `/dev/shm`. The container speaks plain HTTP on port 80. Put a TLS shedder in front.

## Processes

BusyBox init respawns syslog, nginx, the API, and the expiry sweeper. nginx listens on port 80 and proxies to gunicorn on `127.0.0.1:8000`. The API and sweeper drop to the `ity` user. Logs go to syslog only. By default syslog writes `/opt/data/log/messages`. `SYSLOG_STDOUT=Y` writes to stdout. `SYSLOG_SERVER` forwards to a remote collector.

## Configuration

`/opt/data/etc/config.yaml`. Unknown keys are rejected. DS digests are hard-coded as SHA-256 then SHA-384.

| Key | Default |
| --- | --- |
| `parent_zones` | required |
| `vetted_providers` | required |
| `pow_hmac_secret_file` | `/opt/data/etc/pow.key` (created when absent) |
| `pow_difficulty` | `20` |
| `pow_ttl_seconds` | `120` |
| `recover_challenge_ttl_seconds` | `300` |
| `lease_days` | `365` |
| `renew_cooldown_days` | `7` |
| `quarantine_days` | `0` |
| `reserved_names` | `www`, `mail`, `ns1`, `ns2`, `api`, `admin` |
| `resolver_base_url` | `https://api.isthisyou.org/` |
| `trusted_proxies` | empty |
| `log_level` | `info` |

Each parent zone sets `name`, `parent_ns`, and either `knot_socket` or RFC 2136 `server` with optional `port` and `tsig_key_file`.

## Health

`GET /health` returns `{"status":"ok"}` when the database is reachable. The image `HEALTHCHECK` calls `/usr/local/bin/healthcheck`.

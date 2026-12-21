"""Write the nginx reverse-proxy configuration to ``/run/nginx/nginx.conf``."""

from __future__ import annotations

import sys
from pathlib import Path

from registry.config import GUNICORN_BIND, ConfigError, load_settings


def render(trusted_proxies: tuple[str, ...]) -> str:
    real_ip = ""
    if trusted_proxies:
        lines = ["    set_real_ip_from  " + cidr + ";" for cidr in trusted_proxies]
        real_ip = "\n".join(lines) + "\n    real_ip_header    X-Forwarded-For;\n    real_ip_recursive on;\n"
    return f"""worker_processes 1;
pid /run/nginx/nginx.pid;
error_log syslog:server=unix:/dev/log,facility=daemon,tag=nginx,severity=error;
daemon off;
events {{ worker_connections 128; }}
http {{
    access_log syslog:server=unix:/dev/log,facility=daemon,tag=nginx,severity=info;
    client_body_temp_path /tmp/nginx-body;
    proxy_temp_path /tmp/nginx-proxy;
    client_max_body_size 64k;
    server {{
        listen 80;
        server_name _;
{real_ip}        location / {{
            proxy_pass http://{GUNICORN_BIND};
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        }}
    }}
}}
"""


def main() -> None:
    try:
        settings = load_settings()
    except ConfigError as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1) from exc
    path = Path("/run/nginx/nginx.conf")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render(settings.trusted_proxies), encoding="utf-8")


if __name__ == "__main__":
    main()

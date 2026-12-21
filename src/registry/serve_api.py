"""Validate configuration, then exec gunicorn."""

from __future__ import annotations

import os

from registry.config import GUNICORN_BIND, ConfigError, ensure_pow_secret, load_settings
from registry.logutil import log, set_ident, set_log_level


def main() -> None:
    set_ident("registry")
    try:
        settings = load_settings()
        ensure_pow_secret(settings.pow_hmac_secret_file)
        set_log_level(settings.log_level)
    except (ConfigError, ValueError) as exc:
        log("err", "configuration error", error=str(exc))
        raise SystemExit(1) from exc
    log("info", "starting api", bind=GUNICORN_BIND)
    os.execvp(
        "gunicorn",
        [
            "gunicorn",
            "-c",
            "/app/gunicorn.conf.py",
            "--control-socket",
            "/run/gunicorn.ctl",
            "--bind",
            GUNICORN_BIND,
            "--workers",
            os.environ.get("GUNICORN_WORKERS", "2"),
            "--timeout",
            "60",
            "registry.wsgi:app",
        ],
    )


if __name__ == "__main__":
    main()

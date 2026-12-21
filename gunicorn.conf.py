"""Gunicorn logging and the control socket.

Logs go to syslog only. The control socket is on /run, which is /dev/shm.
There is no PID file.
"""

from registry.config import GUNICORN_BIND, load_settings
from registry.logutil import python_level_name

bind = GUNICORN_BIND
workers = 2
timeout = 60
graceful_timeout = 10
keepalive = 2
pidfile = None
accesslog = None
errorlog = None
capture_output = False
worker_tmp_dir = "/dev/shm"
control_socket = "/run/gunicorn.ctl"

try:
    _level = python_level_name(load_settings().log_level)
except Exception:
    _level = "INFO"

logconfig_dict = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "msg": {
            "format": "registry: %(message)s",
        },
    },
    "handlers": {
        "syslog": {
            "class": "logging.handlers.SysLogHandler",
            "address": "/dev/log",
            "formatter": "msg",
        },
    },
    "loggers": {
        "gunicorn.error": {
            "level": _level,
            "handlers": ["syslog"],
            "propagate": False,
        },
        "gunicorn.access": {
            "level": _level,
            "handlers": ["syslog"],
            "propagate": False,
        },
    },
    "root": {
        "level": _level,
        "handlers": ["syslog"],
    },
}

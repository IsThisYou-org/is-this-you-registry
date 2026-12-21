"""Flask HTTP API."""

from __future__ import annotations

from flask import Flask, jsonify, request

from registry.config import MAX_BODY_BYTES, Settings, ensure_pow_secret, load_settings
from registry.errors import ApiError, invalid_request
from registry.logutil import log, set_ident
from registry.parent import ParentBackend, backend_for
from registry.service import Registry, client_ip
from registry.store import Store
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from registry.doh import DohClient


def create_app(
    settings: Settings | None = None,
    store: Store | None = None,
    parents: dict[str, ParentBackend] | None = None,
    secret: bytes | None = None,
    lookup: DohClient | None = None,
) -> Flask:
    settings = settings or load_settings()
    store = store or Store(settings.db_path)
    if parents is None:
        parents = {zone.name: backend_for(zone) for zone in settings.parent_zones}
    if secret is None:
        secret = ensure_pow_secret(settings.pow_hmac_secret_file)
    registry = Registry(settings, store, parents, secret, lookup=lookup)

    app = Flask("registry")
    app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES
    app.config["registry"] = registry
    set_ident("registry")

    @app.errorhandler(ApiError)
    def _api_error(exc: ApiError):
        return jsonify(exc.body()), exc.status

    @app.errorhandler(413)
    def _too_large(_exc):
        return jsonify({"error": "invalid_request", "message": "request body exceeds the size limit"}), 400

    @app.get("/health")
    def health():
        try:
            store.ping()
        except Exception:
            return jsonify({"status": "degraded"}), 503
        return jsonify({"status": "ok"})

    @app.get("/v1/config")
    def public_config():
        return jsonify(registry.public_config())

    @app.get("/v1/check")
    def check():
        domain = request.args.get("domain")
        if domain is None:
            raise invalid_request("domain query parameter is required")
        return jsonify(registry.check(domain))

    @app.post("/v1/challenge")
    def challenge():
        return jsonify(registry.challenge(_json_body(), _ip(settings)))

    @app.post("/v1/register")
    def register():
        return jsonify(registry.register(_json_body()))

    @app.post("/v1/renew")
    def renew():
        return jsonify(registry.renew(_json_body(), _ip(settings)))

    @app.post("/v1/recover/challenge")
    def recover_challenge():
        return jsonify(registry.recover_challenge(_json_body(), _ip(settings)))

    @app.post("/v1/recover")
    def recover():
        return jsonify(registry.recover(_json_body(), _ip(settings)))

    @app.after_request
    def _log_request(response):
        if request.path != "/health" or response.status_code >= 400:
            log("info", "request", method=request.method, path=request.path, status=response.status_code)
        return response

    return app


def _json_body() -> object:
    if not request.data:
        raise invalid_request("request body must be JSON")
    payload = request.get_json(silent=True)
    if payload is None:
        raise invalid_request("request body must be JSON")
    return payload


def _ip(settings: Settings) -> str:
    forwarded = request.headers.get("X-Forwarded-For") or request.headers.get("X-Real-IP")
    return client_ip(request.remote_addr, forwarded, settings.trusted_proxies)

"""Pytest fixtures."""

from __future__ import annotations

import pytest

from tests.support import make_app


@pytest.fixture
def app(tmp_path):
    return make_app(tmp_path)


@pytest.fixture
def client(app):
    return app.test_client()

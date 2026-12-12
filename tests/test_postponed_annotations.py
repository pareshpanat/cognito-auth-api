"""Regression test: route modules may use ``from __future__ import annotations``.

py-cheema-api < 1.0.4 treated ``body: Model`` as a missing query parameter when
annotations were strings, so every POST returned 422. This module deliberately
uses the postponed-annotations import.
"""
from __future__ import annotations

from cheema import Cheema, Model, field

from tests.helpers import HostTestClient


class Payload(Model):
    email: str = field(min_len=3)


def make_app() -> Cheema:
    app = Cheema()

    @app.post("/x")
    async def create(body: Payload):
        return {"email": body.email}

    return app


def test_body_model_is_recognised_with_postponed_annotations():
    r = HostTestClient(make_app()).post("/x", json={"email": "a@b.co"})
    assert r.status_code == 200
    assert r.json() == {"email": "a@b.co"}


def test_validation_still_applies_with_postponed_annotations():
    r = HostTestClient(make_app()).post("/x", json={"email": "a"})
    assert r.status_code == 422

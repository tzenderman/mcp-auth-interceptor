"""The interceptor's ALLOW/DENY decisions, so a dependency upgrade can't silently
open the gate. Signatures are checked with the real ScaleKit verifier."""

import base64
import hashlib
import hmac
import json
import time

import pytest
from scalekit import ScalekitClient
from starlette.testclient import TestClient

from interceptor import server

KEY = b"k" * 24
SECRET = "icpsec_" + base64.b64encode(KEY).decode()  # same shape as the real one
SIGNUP = "/auth/interceptors/pre-signup"
SESSION = "/auth/interceptors/pre-session-creation"


def _body(email: str) -> str:
    return json.dumps({"trigger_point": "PRE_SIGNUP", "interceptor_context": {"user_email": email}})


def _signed_headers(body: str, key: bytes = KEY) -> dict[str, str]:
    timestamp = str(int(time.time()))
    digest = hmac.new(key, f"msg_1.{timestamp}.{body}".encode(), hashlib.sha256).digest()
    return {
        "interceptor-id": "msg_1",
        "interceptor-timestamp": timestamp,
        "interceptor-signature": "v1," + base64.b64encode(digest).decode(),
        "content-type": "application/json",
    }


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setattr(server, "ALLOWED_EMAILS", {"ok@example.com"})
    monkeypatch.setattr(server, "SCALEKIT_INTERCEPTOR_SECRET", "")
    monkeypatch.setattr(server, "scalekit_client", None)
    return TestClient(server.app)


@pytest.fixture
def signed_client(client, monkeypatch):
    # The real client authenticates over the network on construction; verifying an
    # interceptor payload uses none of that state.
    monkeypatch.setattr(server, "SCALEKIT_INTERCEPTOR_SECRET", SECRET)
    monkeypatch.setattr(server, "scalekit_client", ScalekitClient.__new__(ScalekitClient))
    return client


def test_health(client):
    response = client.get("/health")
    assert response.status_code == 200


@pytest.mark.parametrize("path", [SIGNUP, SESSION])
def test_allowlisted_email_is_allowed(client, path):
    response = client.post(path, content=_body("OK@example.com"))
    assert response.json() == {"decision": "ALLOW"}


@pytest.mark.parametrize("path", [SIGNUP, SESSION])
def test_other_email_is_denied(client, path):
    response = client.post(path, content=_body("intruder@example.com"))
    assert response.json()["decision"] == "DENY"


def test_malformed_body_is_denied(client):
    response = client.post(SIGNUP, content="not json")
    assert response.json()["decision"] == "DENY"


def test_valid_signature_is_checked_then_allowed(signed_client):
    body = _body("ok@example.com")
    response = signed_client.post(SIGNUP, content=body, headers=_signed_headers(body))
    assert response.json() == {"decision": "ALLOW"}


def test_wrong_signature_is_denied_even_for_allowlisted_email(signed_client):
    body = _body("ok@example.com")
    response = signed_client.post(SIGNUP, content=body, headers=_signed_headers(body, key=b"x" * 24))
    assert response.json()["decision"] == "DENY"


def test_missing_signature_is_denied(signed_client):
    response = signed_client.post(SIGNUP, content=_body("ok@example.com"))
    assert response.json()["decision"] == "DENY"

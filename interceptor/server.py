"""Centralized ScaleKit email-allowlist interceptor service.

Hosts the PRE_SIGNUP / PRE_SESSION_CREATION interceptor endpoints for the whole
ScaleKit environment, decoupled from any individual product MCP server. Point the
environment's two interceptors at this service so the allowlist survives retiring
or restarting any individual MCP server.

Endpoints:
  GET  /health
  POST /auth/interceptors/pre-signup
  POST /auth/interceptors/pre-session-creation

Environment variables:
  ALLOWED_EMAILS               Comma-separated allowlist (empty = allow all authenticated users)
  SCALEKIT_ENVIRONMENT_URL     ScaleKit environment URL (e.g. https://jeanpaul.scalekit.com)
  SCALEKIT_CLIENT_ID           ScaleKit environment client id
  SCALEKIT_CLIENT_SECRET       ScaleKit environment client secret
  SCALEKIT_INTERCEPTOR_SECRET  Interceptor signing secret (icpsec_...); when set, signatures are verified
  MCP_LOG_LEVEL                Log level (default INFO)
"""

from __future__ import annotations

import json
import logging
import os

from scalekit import ScalekitClient
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

logging.basicConfig(
    level=os.getenv("MCP_LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(name)s %(levelname)s: %(message)s",
)
logger = logging.getLogger("interceptor")

SCALEKIT_ENVIRONMENT_URL = os.getenv("SCALEKIT_ENVIRONMENT_URL")
SCALEKIT_CLIENT_ID = os.getenv("SCALEKIT_CLIENT_ID", "")
SCALEKIT_CLIENT_SECRET = os.getenv("SCALEKIT_CLIENT_SECRET", "")
SCALEKIT_INTERCEPTOR_SECRET = os.getenv("SCALEKIT_INTERCEPTOR_SECRET", "")

ALLOWED_EMAILS: set[str] = {
    email.strip().lower()
    for email in os.getenv("ALLOWED_EMAILS", "").split(",")
    if email.strip()
}

# ScaleKit client is only needed to verify interceptor request signatures.
scalekit_client: ScalekitClient | None = None
if SCALEKIT_ENVIRONMENT_URL and SCALEKIT_CLIENT_ID and SCALEKIT_CLIENT_SECRET:
    scalekit_client = ScalekitClient(
        SCALEKIT_ENVIRONMENT_URL,
        SCALEKIT_CLIENT_ID,
        SCALEKIT_CLIENT_SECRET,
    )

SIGNATURE_VERIFICATION_ENABLED = bool(SCALEKIT_INTERCEPTOR_SECRET and scalekit_client)


def is_email_allowed(email: str) -> bool:
    """Allow if the email is in the allowlist. Empty allowlist = allow all."""
    if not ALLOWED_EMAILS:
        return True
    return email.lower() in ALLOWED_EMAILS


def verify_interceptor_signature(request: Request, body: bytes) -> bool:
    """Verify the request genuinely came from ScaleKit.

    Returns True (allow processing) when verification is not configured.
    """
    if not SCALEKIT_INTERCEPTOR_SECRET:
        logger.warning("[INTERCEPTOR] No SCALEKIT_INTERCEPTOR_SECRET configured - skipping signature verification")
        return True
    if not scalekit_client:
        logger.warning("[INTERCEPTOR] ScaleKit client not initialized - skipping signature verification")
        return True

    headers = {
        "interceptor-id": request.headers.get("interceptor-id", ""),
        "interceptor-signature": request.headers.get("interceptor-signature", ""),
        "interceptor-timestamp": request.headers.get("interceptor-timestamp", ""),
    }
    try:
        is_valid = scalekit_client.verify_interceptor_payload(
            secret=SCALEKIT_INTERCEPTOR_SECRET,
            headers=headers,
            payload=body,
        )
        if not is_valid:
            logger.warning("[INTERCEPTOR] Invalid signature")
        return is_valid
    except Exception as e:  # noqa: BLE001 - never let verification crash the gate
        logger.error(f"[INTERCEPTOR] Signature verification error: {e}")
        return False


def _extract_email(data: dict) -> str:
    return (
        data.get("interceptor_context", {}).get("user_email", "")
        or data.get("data", {}).get("user", {}).get("email", "")
    )


async def _handle(request: Request, action: str) -> JSONResponse:
    """Shared ALLOW/DENY decision for both interceptor trigger points."""
    try:
        body = await request.body()

        if not verify_interceptor_signature(request, body):
            return JSONResponse({"decision": "DENY", "error": {"message": "Invalid request signature"}})

        data = json.loads(body)
        email = _extract_email(data)
        trigger_point = data.get("trigger_point", "")

        logger.info(f"[INTERCEPTOR] {trigger_point or action} for email: {email}")

        if is_email_allowed(email):
            logger.info(f"[INTERCEPTOR] ALLOW {action} for: {email}")
            return JSONResponse({"decision": "ALLOW"})

        logger.warning(f"[INTERCEPTOR] DENY {action} for: {email} (not in allowlist)")
        return JSONResponse({"decision": "DENY", "error": {"message": f"Email not authorized for {action}"}})

    except Exception as e:  # noqa: BLE001 - fail closed on any processing error
        logger.error(f"[INTERCEPTOR] Error processing {action}: {e}")
        return JSONResponse({"decision": "DENY", "error": {"message": f"Internal error processing {action}"}})


async def handle_pre_signup(request: Request) -> JSONResponse:
    return await _handle(request, "signup")


async def handle_pre_session_creation(request: Request) -> JSONResponse:
    return await _handle(request, "access")


async def handle_health(request: Request) -> JSONResponse:
    return JSONResponse({
        "status": "ok",
        "allowlist_size": len(ALLOWED_EMAILS),
        "signature_verification": SIGNATURE_VERIFICATION_ENABLED,
    })


app = Starlette(routes=[
    Route("/health", handle_health, methods=["GET"]),
    Route("/auth/interceptors/pre-signup", handle_pre_signup, methods=["POST"]),
    Route("/auth/interceptors/pre-session-creation", handle_pre_session_creation, methods=["POST"]),
])


def main() -> None:
    import uvicorn

    if not ALLOWED_EMAILS:
        logger.warning("No ALLOWED_EMAILS configured - all authenticated users will be permitted")
    if not SIGNATURE_VERIFICATION_ENABLED:
        logger.warning("Signature verification disabled - set SCALEKIT_* env vars to enable")

    port = int(os.getenv("PORT", "3000"))
    host = os.getenv("HOST", "0.0.0.0")
    logger.info(f"Starting ScaleKit interceptor service on {host}:{port}")
    logger.info(
        f"Allowlist: {len(ALLOWED_EMAILS)} email(s); signature verification: {SIGNATURE_VERIFICATION_ENABLED}"
    )
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()

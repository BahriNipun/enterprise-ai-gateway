"""TLS workload adapter. Run beside LiteLLM, with a separate read-only CSI mount."""
from contextlib import asynccontextmanager
import json
import os
from pathlib import Path
import re
from uuid import UUID

import httpx
import jwt
from fastapi import FastAPI, HTTPException, Request, Response
from starlette.concurrency import run_in_threadpool

MOUNT = Path("/mnt/customer-keys")


class Entra:
    def __init__(self, tenant, audience):
        self.tenant = str(UUID(tenant))
        self.audience = str(UUID(audience))
        authority = f"https://login.microsoftonline.com/{self.tenant}"
        self.issuer = authority + "/v2.0"
        self.keys = jwt.PyJWKClient(authority + "/discovery/v2.0/keys", timeout=5)

    def verify(self, token):
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "RS256" or not isinstance(header.get("kid"), str):
            raise jwt.InvalidTokenError()
        key = self.keys.get_signing_key_from_jwt(token)
        claims = jwt.decode(token, key.key, algorithms=["RS256"], issuer=self.issuer,
                            audience=self.audience, options={"strict_aud": True,
                            "require": ["exp", "nbf", "iat", "tid", "azp", "idtyp", "ver"]})
        if (claims["tid"] != self.tenant or claims["ver"] != "2.0" or
                claims["idtyp"] != "app" or "scp" in claims or
                not isinstance(claims["azp"], str)):
            raise jwt.InvalidTokenError()
        return self.tenant, claims["azp"]


def resolve(identity):
    records = json.loads((MOUNT / "litellm-workload-identities").read_text(encoding="utf-8"))
    matches = [r for r in records if (r["tenant"], r["client"]) == identity]
    if not matches:
        return None
    record, = matches
    name = record["name"]
    if (not re.fullmatch(r"[a-z][a-z0-9-]{0,48}[a-z0-9]", name) or name == "master"
            or not isinstance(record["models"], list)):
        raise ValueError()
    return record


def read_key(customer):
    key = (MOUNT / f"litellm-{customer['name']}-key").read_text(encoding="ascii")
    if not re.fullmatch(r"sk-[a-zA-Z0-9_-]{20,}", key):
        raise ValueError()
    return key


def create_app(verify, client, registry=resolve, lookup=read_key):
    @asynccontextmanager
    async def lifespan(app):
        async with client:
            yield

    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.router.redirect_slashes = False

    @app.get("/health/live")
    async def live():
        return {"status": "ok"}

    @app.post("/v1/chat/completions")
    async def chat(request: Request):
        auth = request.headers.getlist("authorization")
        if (len(auth) != 1 or len(auth[0]) > 16384 or not auth[0].startswith("Bearer ")
                or request.query_params):
            raise HTTPException(401, "Expected workload token")
        try:
            identity = await run_in_threadpool(verify, auth[0][7:])
        except jwt.PyJWKClientConnectionError:
            raise HTTPException(503, "Identity provider unavailable") from None
        except (jwt.PyJWTError, ValueError, TypeError):
            raise HTTPException(401, "Invalid workload token") from None
        try:
            customer = await run_in_threadpool(registry, identity)
        except (OSError, ValueError, TypeError, KeyError):
            raise HTTPException(503, "Customer registry unavailable") from None
        if customer is None:
            raise HTTPException(403, "Customer unavailable")

        body = bytearray()
        async for part in request.stream():
            if len(body) + len(part) > 12 * 1024**2:
                raise HTTPException(413, "Request too large")
            body.extend(part)
        try:
            payload = json.loads(body)
            if (not isinstance(payload, dict) or
                    set(payload) - {"model", "messages", "temperature", "response_format", "stream"} or
                    payload.get("stream", False) is not False or
                    not isinstance(payload.get("messages"), list)):
                raise ValueError()
            if payload.get("model") not in customer["models"]:
                raise HTTPException(403, "Model unavailable")
            data = json.dumps(payload, allow_nan=False).encode()
        except (ValueError, RecursionError):
            raise HTTPException(400, "Invalid chat request") from None

        try:
            secret = await run_in_threadpool(lookup, customer)
        except (OSError, ValueError):
            raise HTTPException(503, "Customer credential unavailable") from None
        headers = {"Authorization": "Bearer " + secret, "Content-Type": "application/json",
                   "X-Application-Name": customer["name"]}
        trace = request.headers.get("x-correlation-id", "")
        if re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", trace):
            headers["X-Correlation-ID"] = trace
        try:
            result = await client.post("/v1/chat/completions", headers=headers, content=data)
        except httpx.HTTPError:
            raise HTTPException(502, "Gateway unavailable") from None
        if result.status_code != 200 or secret.encode() in result.content:
            status = result.status_code if result.status_code in (400, 413, 429, 503) else 502
            raise HTTPException(status, "Gateway request failed")
        return Response(result.content, media_type="application/json")

    return app


def factory():
    verifier = Entra(os.environ["ENTRA_TENANT_ID"], os.environ["GATEWAY_AUDIENCE"])
    client = httpx.AsyncClient(base_url="http://127.0.0.1:4000", trust_env=False,
                               follow_redirects=False, timeout=55)
    return create_app(verifier.verify, client)

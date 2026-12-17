"""oauth2-revoke-with-a-wrong-client-secret-rejected-and-revokes-nothing."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oauth2-revoke-with-a-wrong-client-secret-rejected-and-revokes-nothing"
GROUP = "oauth2-revocation"
SERVICES = ["cognito-idp"]

# A new prefix domain answers its API as ACTIVE well before its hostname serves requests.
DOMAIN_WAIT_CAP_S = 1200.0


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """/oauth2/revoke for a confidential app client refuses a wrong Basic secret 401 invalid_client
    and the refresh token keeps refreshing; revoked with the real secret it answers 200 with no
    body, and /oauth2/token then refuses the refresh grant as invalid_grant.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/revocation-endpoint.html"""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-rvsecret-pool-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"the pool id is {len(pool_id)} characters and does not read <region>_<alphanumerics>"
    )

    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-rvsecret-app-"),
        GenerateSecret=True,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]
    client_id, secret = app["ClientId"], app["ClientSecret"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id) and re.fullmatch(r"[\w+]{24,64}", secret), (
        f"the client id ({len(client_id)} chars) or secret ({len(secret)} chars) is malformed"
    )
    assert app.get("EnableTokenRevocation") is True, (
        f"a new app client reported EnableTokenRevocation={app.get('EnableTokenRevocation')!r}"
    )
    # Reversing the secret keeps its alphabet and length but not its value.
    forged = secret[::-1] if secret[::-1] != secret else secret[1:] + secret[0]

    prefix = ctx.unique_name("sim2real-rvsecret-")
    idp.create_user_pool_domain(UserPoolId=pool_id, Domain=prefix)
    ctx.on_cleanup(_drop(lambda: idp.delete_user_pool_domain(UserPoolId=pool_id, Domain=prefix),
                         "ResourceNotFoundException", "InvalidParameterException"))
    hosted = _hosted(ctx, pool_id, {"token_endpoint": "/oauth2/token",
                                    "revocation_endpoint": "/oauth2/revoke"})
    token_url, revoke_url = hosted["token_endpoint"], hosted["revocation_endpoint"]

    user = ctx.unique_name("sim2real-rvsecret-user-")
    password = f"Pw-{uuid.uuid4().hex}-bB2!"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_drop(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
                         "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=password,
                                Permanent=True)
    mac = hmac.new(secret.encode(), (user + client_id).encode(), hashlib.sha256).digest()
    token = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": password,
                        "SECRET_HASH": base64.b64encode(mac).decode()},
    )["AuthenticationResult"]["RefreshToken"]
    assert isinstance(token, str) and len(token.split(".")) == 5, (
        "the sign-in's refresh token is not a five-part JWE"
    )

    tls = _tls(ctx.http_verify)
    real, wrong = (client_id, secret), (client_id, forged)

    def refresh() -> tuple[int, dict, bytes]:
        return _send(tls, token_url,
                     {"grant_type": "refresh_token", "refresh_token": token}, real)

    # The refresh grant works before anything is revoked; it also waits for the hostname.
    status, _, raw = _await(ctx, refresh, 200)
    assert "access_token" in _json(raw), f"the refresh grant answered members {sorted(_json(raw))!r}"

    status, headers, raw = _send(tls, revoke_url, {"token": token}, wrong)
    seen = (status, _media(headers), _safe(_json(raw)))
    want = (401, "application/json", {"error": "invalid_client",
                                      "error_description": "Invalid client credentials in request"})
    assert seen == want, f"revoke with a wrong secret answered {seen!r}, expected {want!r}"

    status, _, raw = refresh()
    assert status == 200 and "access_token" in _json(raw), (
        f"after the refused revoke the refresh grant answered HTTP {status} {_safe(_json(raw))!r}"
    )

    status, _, raw = _send(tls, revoke_url, {"token": token}, real)
    assert (status, raw) == (200, b""), (
        f"revoke with the real secret answered HTTP {status} with a {len(raw)}-byte body {raw[:80]!r}"
    )

    # Revocation may take a moment to reach the token endpoint; poll for the refusal.
    deadline = time.monotonic() + 60
    while True:
        status, headers, raw = refresh()
        if status != 200 or time.monotonic() > deadline:
            break
        time.sleep(2)
    seen = (status, _media(headers), _safe(_json(raw)))
    want = (400, "application/json", {"error": "invalid_grant"})
    assert seen == want, f"the revoked token's refresh grant answered {seen!r}, expected {want!r}"


def _send(tls: ssl.SSLContext, url: str, form: dict, basic: tuple[str, str]):
    """One form POST with Basic client authentication: (status, lowercased headers, raw body)."""
    auth = base64.b64encode(":".join(basic).encode()).decode()
    req = urllib.request.Request(
        url, data=urllib.parse.urlencode(form).encode(), method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "Authorization": f"Basic {auth}"})
    for attempt in range(6):
        try:
            with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
                return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
        except urllib.error.HTTPError as err:
            return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()
        except urllib.error.URLError as err:
            # The new name can drop out of DNS between answers; the request was never sent.
            if not isinstance(err.reason, socket.gaierror) or attempt == 5:
                raise
            time.sleep(2.0 * 2 ** attempt)
    raise AssertionError("unreachable")


def _await(ctx, send, want: int):
    """Call ``send`` until its status is ``want``; raise with the last answer when time runs out."""
    left = ctx.time_left()
    budget = DOMAIN_WAIT_CAP_S if left is None else max(60.0, min(DOMAIN_WAIT_CAP_S, left - 150))
    deadline, pause, last = time.monotonic() + budget, 2.0, "nothing"
    while True:
        try:
            answer = send()
            if answer[0] == want:
                return answer
            last = f"HTTP {answer[0]}"
        except (urllib.error.URLError, OSError) as exc:
            last = type(exc).__name__
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"the hosted domain never answered HTTP {want} in "
                                 f"{budget:.0f}s; last answer {last}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _tls(verify) -> ssl.SSLContext:
    """The SSL context ``ctx.http_verify`` names: unverified, a CA bundle, or the default store."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _media(headers: dict) -> str:
    return (headers.get("content-type") or "").split(";")[0].strip()


def _json(raw: bytes) -> dict:
    try:
        doc = json.loads(raw.decode() or "{}")
    except ValueError:
        return {"non_json": raw[:120].decode(errors="replace")}
    return doc if isinstance(doc, dict) else {"non_object": repr(doc)[:120]}


def _safe(doc: dict):
    """A body fit for a failure message: only the member names when it carries tokens."""
    return sorted(doc) if any(k.endswith("_token") for k in doc) else doc


def _drop(delete, *gone: str):
    """A cleanup calling ``delete``; a code outside ``gone`` raises."""

    def call() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _hosted(ctx, pool_id: str, paths: dict) -> dict:
    """The pool's discovery-document endpoints, each ending in its ``paths`` value, to dial."""
    issuer = ctx.service_url(f"https://cognito-idp.{ctx.region}.amazonaws.com") + f"/{pool_id}"
    with urllib.request.urlopen(f"{issuer}/.well-known/openid-configuration", timeout=30,
                                context=_tls(ctx.http_verify)) as resp:
        doc = json.loads(resp.read().decode() or "{}")
    urls = {}
    for field, path in paths.items():
        published = doc.get(field)
        assert isinstance(published, str) and published.endswith(path), (
            f"the pool's discovery document names {field} {published!r}"
        )
        urls[field] = ctx.endpoint_url(published)
    return urls


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

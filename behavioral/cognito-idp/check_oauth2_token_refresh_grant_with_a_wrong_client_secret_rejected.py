"""oauth2-token-refresh-grant-with-a-wrong-client-secret-rejected."""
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

CHECK = "oauth2-token-refresh-grant-with-a-wrong-client-secret-rejected"
GROUP = "oauth2-client-authentication"
SERVICES = ["cognito-idp"]

# A new prefix domain answers its API as ACTIVE well before its hostname serves requests.
DOMAIN_WAIT_CAP_S = 1200.0
CLIENT_ID_SHAPE = re.compile(r"^[\w+]{1,128}$")
SECRET_SHAPE = re.compile(r"^[\w+]{24,64}$")
# The browser origin a single-page app would call the endpoint from.
ORIGIN = "https://app.example.com"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A refresh_token grant at /oauth2/token that authenticates a confidential app client with a
    wrong secret is refused 400 invalid_client, with the browser Origin echoed as allowed, and
    issues nothing; the refresh token stays usable with the real secret.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/token-endpoint.html"""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-rfsecret-pool-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"the pool id has shape {_shape(pool_id)!r}, not <region>_<alphanumerics>"
    )

    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-rfsecret-app-"),
        GenerateSecret=True,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]
    client_id, secret = app["ClientId"], app["ClientSecret"]
    assert CLIENT_ID_SHAPE.fullmatch(client_id) and SECRET_SHAPE.fullmatch(secret), (
        f"client id shape {_shape(client_id)!r}, secret length {len(secret)}"
    )
    # Same length and alphabet as the issued secret, differing in its first character.
    forged = ("z" if secret[0] != "z" else "y") + secret[1:]

    prefix = ctx.unique_name("sim2real-rfsecret-")
    idp.create_user_pool_domain(UserPoolId=pool_id, Domain=prefix)
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool_domain(UserPoolId=pool_id, Domain=prefix),
                         "ResourceNotFoundException", "InvalidParameterException"))
    token_url = _hosted(ctx, pool_id, {"token_endpoint": "/oauth2/token"})["token_endpoint"]

    user = ctx.unique_name("sim2real-rfsecret-user-")
    password = f"Pw-{uuid.uuid4().hex}-aA1!"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_undo(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
                         "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=password,
                                Permanent=True)
    digest = hmac.new(secret.encode(), (user + client_id).encode(), hashlib.sha256).digest()
    refresh = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": password,
                        "SECRET_HASH": base64.b64encode(digest).decode()},
    )["AuthenticationResult"]["RefreshToken"]
    assert isinstance(refresh, str) and len(refresh.split(".")) == 5, (
        "the sign-in's refresh token is not a five-part JWE"
    )

    tls = _tls(ctx.http_verify)
    grant = {"grant_type": "refresh_token", "refresh_token": refresh}

    def refresh_with(key: str) -> tuple[int, dict, dict]:
        return _post(tls, token_url, grant, (client_id, key))

    # The real secret first; it also waits until the new hostname serves the endpoint.
    status, headers, body = _when_served(ctx, lambda: refresh_with(secret), 200)
    assert sorted(body) == ["access_token", "expires_in", "id_token", "token_type"], (
        f"the real secret's refresh grant answered members {sorted(body)!r}"
    )
    assert headers.get("access-control-allow-origin") == ORIGIN, (
        f"the granted answer carried Access-Control-Allow-Origin "
        f"{headers.get('access-control-allow-origin')!r}"
    )

    status, headers, body = refresh_with(forged)
    seen = (status, _media(headers), headers.get("access-control-allow-origin"),
            sorted(body) if "access_token" in body else body)
    want = (400, "application/json", ORIGIN,
            {"error": "invalid_client", "error_description": "invalid_client_secret"})
    assert seen == want, f"a wrong secret's refresh grant answered {seen!r}, expected {want!r}"

    # The refusal revoked nothing: the same refresh token still works with the real secret.
    status, _, body = refresh_with(secret)
    claims = _payload(body["access_token"]) if status == 200 else {}
    assert (status, claims.get("client_id"), claims.get("username"), claims.get("token_use")) == (
        200, client_id, user, "access"), (
        f"after the refusal the real secret answered HTTP {status} with members {sorted(body)!r}; "
        f"client matched {claims.get('client_id') == client_id}, user matched "
        f"{claims.get('username') == user}, token_use {claims.get('token_use')!r}"
    )


def _post(tls: ssl.SSLContext, url: str, form: dict, basic: tuple[str, str]):
    """POST a form with Basic client authentication: (status, lowercased headers, JSON body)."""
    pair = base64.b64encode(f"{basic[0]}:{basic[1]}".encode()).decode()
    req = urllib.request.Request(
        url, data=urllib.parse.urlencode(form).encode(), method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "Authorization": f"Basic {pair}", "Origin": ORIGIN})
    for attempt in range(6):
        try:
            with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
                return resp.status, _lower(resp.headers), _json(resp.read())
        except urllib.error.HTTPError as err:
            return err.code, _lower(err.headers), _json(err.read())
        except urllib.error.URLError as err:
            # A new hostname can fail to resolve between answers; nothing reached the endpoint.
            if not isinstance(err.reason, socket.gaierror) or attempt == 5:
                raise
            time.sleep(2.0 * 2 ** attempt)
    raise AssertionError("unreachable")


def _when_served(ctx, send, want: int):
    """Repeat ``send`` until it answers HTTP ``want``; raise naming the last answer."""
    left = ctx.time_left()
    budget = DOMAIN_WAIT_CAP_S if left is None else max(60.0, min(DOMAIN_WAIT_CAP_S, left - 120))
    deadline, pause, last = time.monotonic() + budget, 2.0, "nothing"
    while True:
        try:
            answer = send()
            if answer[0] == want:
                return answer
            last = f"HTTP {answer[0]} {answer[2].get('error')!r}"
        except (urllib.error.URLError, OSError) as exc:
            last = type(exc).__name__
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"the token endpoint never answered HTTP {want} in "
                                 f"{budget:.0f}s; last answer {last}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _tls(verify) -> ssl.SSLContext:
    """An SSL context honouring ``ctx.http_verify``: False, a CA bundle path, or True."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _lower(headers) -> dict:
    return {k.lower(): v for k, v in headers.items()}


def _media(headers: dict) -> str:
    return (headers.get("content-type") or "").split(";")[0].strip()


def _json(raw: bytes) -> dict:
    try:
        doc = json.loads(raw.decode() or "{}")
    except ValueError:
        return {"non_json": raw[:120].decode(errors="replace")}
    return doc if isinstance(doc, dict) else {"non_object": repr(doc)[:120]}


def _payload(jwt: str) -> dict:
    """The claims of a compact JWS, unverified."""
    parts = jwt.split(".")
    assert len(parts) == 3, f"an access token had {len(parts)} segments, expected 3"
    return json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))


def _shape(value: str) -> str:
    return re.sub(r"[0-9]", "9", re.sub(r"[A-Za-z]", "a", value))


def _undo(delete, *gone: str):
    """A cleanup calling ``delete``; only the codes in ``gone`` mean it was already deleted."""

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

"""oauth2-token-endpoint-answers-a-browser-origin-with-cors."""
from __future__ import annotations

import base64
import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oauth2-token-endpoint-answers-a-browser-origin-with-cors"
GROUP = "oauth2-cors"
SERVICES = ["cognito-idp"]

ORIGIN = "https://app.example.com"
ECHOED = {"access-control-allow-origin": ORIGIN, "access-control-allow-credentials": "true",
          "vary": "Access-Control-Request-Headers"}
# A prefix domain reports ACTIVE before its hostname answers; this bounds that wait.
DOMAIN_SERVE_DEADLINE_S = 1200.0


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """/oauth2/token answers a browser origin's preflight and its token requests, granted or
    refused, by echoing that origin in Access-Control-Allow-Origin with credentials allowed;
    the preflight allows POST and the requested headers for 1800 seconds.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/token-endpoint.html"""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-tokencors-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"the new user pool id has the form {re.sub(r'[0-9A-Za-z]', 'x', pool_id)!r}"
    )
    api = ctx.unique_name("sim2real-tokencors-api-")
    idp.create_resource_server(UserPoolId=pool_id, Identifier=api, Name="catalog",
                               Scopes=[{"ScopeName": "items.read", "ScopeDescription": "read items"}])
    scope = f"{api}/items.read"
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-tokencors-app-"),
        GenerateSecret=True, AllowedOAuthFlowsUserPoolClient=True,
        AllowedOAuthFlows=["client_credentials"], AllowedOAuthScopes=[scope],
    )["UserPoolClient"]
    prefix = ctx.unique_name("sim2real-tokencors-")
    idp.create_user_pool_domain(UserPoolId=pool_id, Domain=prefix)
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool_domain(UserPoolId=pool_id, Domain=prefix),
                         "ResourceNotFoundException"))
    tls = _tls_context(ctx.http_verify)
    endpoint = _token_endpoint(ctx, tls, pool_id)
    form = {"grant_type": "client_credentials", "scope": scope}
    secret = app["ClientSecret"]
    wrong = secret[:-1] + ("x" if secret[-1] != "x" else "y")

    status, headers, body = _await_status(
        ctx, lambda: _post_token(tls, endpoint, form, app["ClientId"], secret), 200)
    granted_cors = _cors_headers(headers)
    assert granted_cors == ECHOED, (
        f"the granted cross-origin answer carried CORS headers {granted_cors!r}"
    )
    assert _jwt_payload(body["access_token"]).get("client_id") == app["ClientId"], (
        "the granted cross-origin answer's token names another client"
    )

    status, headers, body = _post_token(tls, endpoint, form, app["ClientId"], wrong)
    refused_cors = _cors_headers(headers)
    assert (status, body, refused_cors) == (
        400, {"error": "invalid_client", "error_description": "invalid_client_secret"}, ECHOED), (
        f"a cross-origin request with a wrong secret answered HTTP {status} with "
        f"{body if 'access_token' not in body else sorted(body)!r} and CORS headers {refused_cors!r}"
    )

    preflight = urllib.request.Request(endpoint, method="OPTIONS", headers={
        "Origin": ORIGIN, "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "authorization,content-type"})
    try:
        with urllib.request.urlopen(preflight, timeout=30, context=tls) as resp:
            status, headers = resp.status, resp.headers
    except urllib.error.HTTPError as err:
        status, headers = err.code, err.headers
    answered = _cors_headers(headers)
    allowed = {**ECHOED, "access-control-allow-methods": "POST",
               "access-control-allow-headers": "authorization, content-type",
               "access-control-max-age": "1800"}
    assert (status, answered) == (200, allowed), (
        f"the preflight answered HTTP {status} with CORS headers {answered!r}"
    )

def _token_endpoint(ctx, tls, pool_id: str) -> str:
    """The token endpoint the pool's discovery document names once it lists the prefix domain."""
    base = ctx.service_url(f"https://cognito-idp.{ctx.region}.amazonaws.com")
    url = f"{base}/{pool_id}/.well-known/openid-configuration"
    deadline, named = time.monotonic() + 120, None
    while True:
        with urllib.request.urlopen(url, timeout=30, context=tls) as resp:
            named = json.loads(resp.read().decode()).get("token_endpoint")
        if isinstance(named, str) and urllib.parse.urlsplit(named).path == "/oauth2/token":
            return ctx.endpoint_url(named)
        if time.monotonic() > deadline:
            raise AssertionError(f"the discovery document never named a domain token endpoint; "
                                 f"last token_endpoint path {urllib.parse.urlsplit(str(named)).path!r}")
        time.sleep(2)


def _post_token(tls, url: str, form: dict, client_id: str, secret: str):
    """POST ``form`` from the browser origin with client_secret_basic; status, headers, body."""
    pair = f"{client_id}:{secret}".encode()
    request = urllib.request.Request(
        url, method="POST", data=urllib.parse.urlencode(form).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": ORIGIN,
                 "Authorization": "Basic " + base64.b64encode(pair).decode()})
    try:
        with urllib.request.urlopen(request, timeout=30, context=tls) as resp:
            return resp.status, resp.headers, _json_body(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, err.headers, _json_body(err.read())


def _cors_headers(headers) -> dict:
    return {k.lower(): v for k, v in headers.items()
            if k.lower().startswith("access-control-") or k.lower() == "vary"}


def _await_status(ctx, send, want: int):
    """Resend until ``send`` answers ``want``, while the new hostname comes up."""
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    budget = max(60.0, min(DOMAIN_SERVE_DEADLINE_S, left - 150.0))
    deadline, pause, last = time.monotonic() + budget, 2.0, None
    while True:
        try:
            answer = send()
            if answer[0] == want:
                return answer
            last = (answer[0], answer[2].get("error"))
        except (urllib.error.URLError, OSError) as exc:
            last = type(exc).__name__
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"the token endpoint did not answer HTTP {want} in "
                                 f"{budget:.0f}s; last answer {last!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _json_body(raw: bytes) -> dict:
    try:
        parsed = json.loads(raw.decode() or "{}")
    except ValueError:
        return {"non_json": raw[:100].decode(errors="replace")}
    return parsed if isinstance(parsed, dict) else {"non_object": repr(parsed)[:100]}


def _jwt_payload(token: str) -> dict:
    middle = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(middle + "=" * (-len(middle) % 4)))


def _tls_context(verify) -> ssl.SSLContext:
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _undo(call, *gone: str):
    """Teardown running ``call``; only the resource's not-found codes count as already deleted."""

    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

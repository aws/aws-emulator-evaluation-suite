"""oauth2-token-password-grant-type-rejected."""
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

CHECK = "oauth2-token-password-grant-type-rejected"
GROUP = "oauth2-grants"
SERVICES = ["cognito-idp"]

# A prefix domain reports ACTIVE before its hostname answers; this bounds that wait.
DOMAIN_SERVE_DEADLINE_S = 1200.0


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """/oauth2/token answers grant_type password, which it does not support, with 400
    unsupported_grant_type and no token, while the same client's client_credentials grant
    is issued an access token before and after the refusal.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/token-endpoint.html"""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-granttype-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                         "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"the new user pool id has the form {re.sub(r'[0-9A-Za-z]', 'x', pool_id)!r}"
    )
    api = ctx.unique_name("sim2real-granttype-api-")
    idp.create_resource_server(UserPoolId=pool_id, Identifier=api, Name="ledger",
                               Scopes=[{"ScopeName": "entries.read",
                                        "ScopeDescription": "read ledger entries"}])
    scope = f"{api}/entries.read"
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-granttype-app-"),
        GenerateSecret=True, AllowedOAuthFlowsUserPoolClient=True,
        AllowedOAuthFlows=["client_credentials"], AllowedOAuthScopes=[scope],
    )["UserPoolClient"]
    prefix = ctx.unique_name("sim2real-granttype-")
    idp.create_user_pool_domain(UserPoolId=pool_id, Domain=prefix)
    ctx.on_cleanup(_undo(lambda: idp.delete_user_pool_domain(UserPoolId=pool_id, Domain=prefix),
                         "ResourceNotFoundException"))
    tls = _tls_context(ctx.http_verify)
    endpoint = _token_endpoint(ctx, tls, pool_id)
    granted = {"grant_type": "client_credentials", "scope": scope}

    status, body = _await_status(ctx, lambda: _post_token(tls, endpoint, granted, app), 200)
    assert body.get("token_type") == "Bearer" and isinstance(body.get("access_token"), str), (
        f"the client_credentials grant answered members {sorted(body)!r}"
    )

    refused = {"grant_type": "password", "scope": scope}
    status, body = _post_token(tls, endpoint, refused, app)
    assert (status, body) == (400, {"error": "unsupported_grant_type"}), (
        f"grant_type password answered HTTP {status} with "
        f"{body if 'access_token' not in body else sorted(body)!r}"
    )

    status, body = _post_token(tls, endpoint, granted, app)
    assert status == 200, f"after the refusal the client_credentials grant answered HTTP {status}"
    claims = _jwt_payload(body["access_token"])
    assert (claims.get("client_id"), claims.get("scope")) == (app["ClientId"], scope), (
        f"the later token matched client_id {claims.get('client_id') == app['ClientId']!r} "
        f"with scope {claims.get('scope')!r}"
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


def _post_token(tls, url: str, form: dict, client: dict) -> tuple[int, dict]:
    """POST ``form`` with the client's id and secret in the body (client_secret_post)."""
    fields = {**form, "client_id": client["ClientId"], "client_secret": client["ClientSecret"]}
    request = urllib.request.Request(
        url, method="POST", data=urllib.parse.urlencode(fields).encode(),
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(request, timeout=30, context=tls) as resp:
            return resp.status, _json_body(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, _json_body(err.read())


def _await_status(ctx, send, want: int) -> tuple[int, dict]:
    """Resend until ``send`` answers ``want``, while the new hostname comes up."""
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    budget = max(60.0, min(DOMAIN_SERVE_DEADLINE_S, left - 150.0))
    deadline, pause, last = time.monotonic() + budget, 2.0, None
    while True:
        try:
            status, body = send()
            if status == want:
                return status, body
            last = (status, body.get("error"))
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

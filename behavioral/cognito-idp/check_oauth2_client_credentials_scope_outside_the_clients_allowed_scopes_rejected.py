"""oauth2-client-credentials-scope-outside-the-clients-allowed-scopes-rejected."""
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

CHECK = "oauth2-client-credentials-scope-outside-the-clients-allowed-scopes-rejected"
GROUP = "oauth2-scopes"
SERVICES = ["cognito-idp"]

DOMAIN_SERVE_S = 900.0


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A client_credentials request for a resource-server scope that exists but is not in the app
    client's AllowedOAuthScopes is refused with 400 invalid_grant, alone or beside an allowed one,
    while a sibling client holding that scope is granted it; once allowed, the same request is."""
    cip = ctx.client("cognito-idp")
    pool = cip.create_user_pool(
        PoolName=ctx.unique_name("sim2real-scopegate-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: cip.delete_user_pool(UserPoolId=pool),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool), (
        f"CreateUserPool answered an Id of length {len(pool)!r}, not <region>_<alphanumerics>"
    )

    server = ctx.unique_name("sim2real-scopegate-ledger-")
    cip.create_resource_server(
        UserPoolId=pool, Identifier=server, Name="ledger",
        Scopes=[{"ScopeName": "entries.list", "ScopeDescription": "list entries"},
                {"ScopeName": "entries.post", "ScopeDescription": "post entries"}],
    )
    ctx.on_cleanup(_teardown(lambda: cip.delete_resource_server(UserPoolId=pool, Identifier=server),
                             "ResourceNotFoundException"))
    listing, posting = f"{server}/entries.list", f"{server}/entries.post"

    def m2m_client(name: str, scopes: list[str]) -> dict:
        made = cip.create_user_pool_client(
            UserPoolId=pool, ClientName=name, GenerateSecret=True,
            AllowedOAuthFlowsUserPoolClient=True, AllowedOAuthFlows=["client_credentials"],
            AllowedOAuthScopes=scopes,
        )["UserPoolClient"]
        ctx.on_cleanup(_teardown(lambda cid=made["ClientId"]: cip.delete_user_pool_client(
            UserPoolId=pool, ClientId=cid), "ResourceNotFoundException"))
        cid, secret = made.get("ClientId"), made.get("ClientSecret")
        assert isinstance(cid, str) and re.fullmatch(r"[\w+]{1,128}", cid), (
            f"the {name} client's ClientId is a {type(cid).__name__} outside [\\w+]{{1,128}}"
        )
        assert isinstance(secret, str) and re.fullmatch(r"[\w+]{24,64}", secret), (
            f"the {name} client's generated ClientSecret is a {type(secret).__name__} "
            "outside [\\w+]{24,64}"
        )
        return made

    reader = m2m_client("reader", [listing])
    writer = m2m_client("writer", [posting])
    assert reader["ClientId"] != writer["ClientId"], "both app clients answered the same ClientId"
    assert reader["ClientSecret"] != writer["ClientSecret"], "both app clients got the same secret"

    prefix = ctx.unique_name("sim2real-scopegate-")
    cip.create_user_pool_domain(UserPoolId=pool, Domain=prefix)
    ctx.on_cleanup(_teardown(lambda: cip.delete_user_pool_domain(UserPoolId=pool, Domain=prefix),
                             "ResourceNotFoundException"))

    _await_active(ctx, cip, prefix)
    tls = _tls(ctx.http_verify)
    endpoint = _discovered_token_url(ctx, tls, pool)

    def grant(client: dict, scope: str) -> tuple[int | None, dict]:
        return _post(tls, endpoint, client, {"grant_type": "client_credentials", "scope": scope})

    # Controls: each client is granted its own scope, which also waits out the new domain.
    status, body = _until(ctx, lambda: grant(reader, listing), lambda answer: True)
    assert _scope_of(body) == listing, f"the reader's own scope was granted as {_scope_of(body)!r}"
    status, body = grant(writer, posting)
    assert (status, _scope_of(body)) == (200, posting), (
        f"the writer's own scope answered HTTP {status!r} with members {sorted(body)!r}"
    )

    refused = (400, {"error": "invalid_grant"})
    answer = grant(reader, posting)
    assert answer == refused, (
        f"the reader asking for the writer's scope answered {answer!r}, expected {refused!r}"
    )
    answer = grant(reader, f"{listing} {posting}")
    assert answer == refused, (
        f"the reader asking for its own scope and the writer's answered {answer!r}, "
        f"expected {refused!r} for the whole request"
    )
    allowed = cip.describe_user_pool_client(UserPoolId=pool, ClientId=reader["ClientId"])[
        "UserPoolClient"]["AllowedOAuthScopes"]
    assert allowed == [listing], f"the reader's AllowedOAuthScopes read back as {allowed!r}"

    cip.update_user_pool_client(
        UserPoolId=pool, ClientId=reader["ClientId"], ClientName="reader",
        AllowedOAuthFlowsUserPoolClient=True, AllowedOAuthFlows=["client_credentials"],
        AllowedOAuthScopes=[listing, posting],
    )
    # The widened client reaches the token endpoint asynchronously; only the refusal is waited on.
    status, body = _until(ctx, lambda: grant(reader, posting), lambda answer: answer == refused)
    claims = _payload(body["access_token"])
    assert (claims.get("client_id"), claims.get("scope")) == (reader["ClientId"], posting), (
        f"once allowed, the reader's token carried client_id/scope "
        f"{(claims.get('client_id'), claims.get('scope'))!r}"
    )


def _post(tls, url: str, client: dict, fields: dict) -> tuple[int | None, dict]:
    """A token request with the client's credentials in the body (client_secret_post)."""
    data = dict(fields, client_id=client["ClientId"], client_secret=client["ClientSecret"])
    req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode(), method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            return resp.status, _parse(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, _parse(err.read())
    except (urllib.error.URLError, OSError) as exc:
        return None, {"unanswered": f"{type(exc).__name__}: {exc}"[:160]}


def _parse(raw: bytes) -> dict:
    try:
        doc = json.loads(raw.decode() or "{}")
    except ValueError:
        return {"text": raw[:120].decode(errors="replace")}
    return doc if isinstance(doc, dict) else {"value": repr(doc)[:120]}


def _until(ctx, send, retry_on) -> tuple[int, dict]:
    """Repeat ``send`` until HTTP 200. A missing answer or one ``retry_on`` accepts is retried
    with backoff inside the budget; anything else raises."""
    left = ctx.time_left()
    limit_s = DOMAIN_SERVE_S if left is None else max(5.0, min(DOMAIN_SERVE_S, left - 60))
    stop, nap = time.monotonic() + limit_s, 1.0
    while True:
        answer = send()
        if answer[0] == 200:
            return answer
        if answer[0] is not None and not retry_on(answer):
            raise AssertionError(f"the token endpoint answered {answer!r}, expected HTTP 200")
        if time.monotonic() + nap > stop:
            raise AssertionError(f"no HTTP 200 within {limit_s:.0f}s; last answer {answer!r}")
        time.sleep(nap)
        nap = min(nap * 2, 2.0)


def _await_active(ctx, cip, prefix: str) -> None:
    """Wait for the domain's ACTIVE status before its new hostname is ever resolved."""
    left = ctx.time_left()
    limit_s = DOMAIN_SERVE_S if left is None else max(5.0, min(DOMAIN_SERVE_S, left - 90))
    stop = time.monotonic() + limit_s
    while True:
        state = cip.describe_user_pool_domain(Domain=prefix)["DomainDescription"].get("Status")
        if state == "ACTIVE":
            return
        if time.monotonic() + 2 > stop:
            raise AssertionError(f"domain status {state!r} after {limit_s:.0f}s, never ACTIVE")
        time.sleep(2)


def _payload(token: str) -> dict:
    segment = token.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


def _scope_of(body: dict):
    """The scope claim of the response's access token, or None when it carries no token."""
    token = body.get("access_token")
    return _payload(token).get("scope") if isinstance(token, str) else None


def _discovered_token_url(ctx, tls, pool: str) -> str:
    base = ctx.service_url(f"https://cognito-idp.{ctx.region}.amazonaws.com")
    with urllib.request.urlopen(f"{base}/{pool}/.well-known/openid-configuration", timeout=30,
                                context=tls) as resp:
        doc = json.loads(resp.read().decode())
    url = doc.get("token_endpoint")
    assert isinstance(doc.get("issuer"), str) and doc["issuer"].endswith(f"/{pool}"), (
        "OpenID discovery published an issuer that does not end with the pool's Id"
    )
    assert isinstance(url, str) and url.endswith("/oauth2/token"), (
        f"OpenID discovery published token_endpoint {url!r}"
    )
    return ctx.endpoint_url(url)


def _teardown(undo, *not_found: str):
    """Cleanup that runs ``undo()``; only the resource's ``not_found`` codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tls(verify) -> ssl.SSLContext:
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

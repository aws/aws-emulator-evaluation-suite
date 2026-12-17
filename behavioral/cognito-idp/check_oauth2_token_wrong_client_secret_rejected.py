"""oauth2-token-wrong-client-secret-rejected."""
from __future__ import annotations

import base64
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oauth2-token-wrong-client-secret-rejected"
GROUP = "oauth2-client-authentication"
SERVICES = ["cognito-idp"]

# A new prefix domain is ACTIVE at once but its hostname can take several minutes to serve.
DOMAIN_READY_TIMEOUT_S = 1200.0
SCOPE_NAME = "inventory.read"
REFUSED = {"error": "invalid_client", "error_description": "invalid_client_secret"}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A client_credentials request at /oauth2/token whose client secret is wrong, sent as Basic
    authorization or in the form body, is refused with invalid_client and issues no token, while
    the same request with the app client's real secret is granted an access token."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-badsecret-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    server_id = ctx.unique_name("sim2real-badsecret-api-")
    idp.create_resource_server(
        UserPoolId=pool_id, Identifier=server_id, Name="badsecret api",
        Scopes=[{"ScopeName": SCOPE_NAME, "ScopeDescription": "read the inventory"}],
    )
    scope = f"{server_id}/{SCOPE_NAME}"
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-badsecret-app-"),
        GenerateSecret=True, AllowedOAuthFlowsUserPoolClient=True,
        AllowedOAuthFlows=["client_credentials"], AllowedOAuthScopes=[scope],
    )["UserPoolClient"]
    client_id, secret = app["ClientId"], app["ClientSecret"]
    # One character changed: the same shape and length as the real secret, but not it.
    wrong = secret[:-1] + ("b" if secret[-1] != "b" else "c")

    prefix = ctx.unique_name("sim2real-badsecret-")
    idp.create_user_pool_domain(UserPoolId=pool_id, Domain=prefix)
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool_domain(UserPoolId=pool_id, Domain=prefix),
                             "ResourceNotFoundException", "InvalidParameterException"))
    token_url = _hosted(ctx, pool_id, {"token_endpoint": "/oauth2/token"})["token_endpoint"]
    tls = _tls(ctx.http_verify)
    grant = {"grant_type": "client_credentials", "scope": scope}

    # Positive control, which also waits until the new hostname serves.
    status, body = _until_served(ctx, lambda: _token(tls, token_url, grant, basic=(client_id, secret)),
                                 want_status=200)
    assert isinstance(body.get("access_token"), str), (
        f"the real secret was granted HTTP 200 without an access_token; members {sorted(body)!r}"
    )

    status, body = _token(tls, token_url, grant, basic=(client_id, wrong))
    assert (status, body) == (400, REFUSED), (
        f"a wrong secret in Basic authorization returned HTTP {status!r} with members "
        f"{body!r}, expected 400 {REFUSED!r}"
    )
    status, body = _token(tls, token_url, {**grant, "client_id": client_id, "client_secret": wrong})
    assert (status, body) == (400, REFUSED), (
        f"a wrong client_secret in the form body returned HTTP {status!r} with members "
        f"{body!r}, expected 400 {REFUSED!r}"
    )

    # The client is unchanged by the refusals: the real secret still authenticates, in the body too.
    status, body = _token(tls, token_url, {**grant, "client_id": client_id, "client_secret": secret})
    assert status == 200, f"the real client_secret in the form body returned HTTP {status!r}: {body!r}"
    claims = _claims(body["access_token"])
    assert (claims.get("client_id"), claims.get("scope"), claims.get("token_use")) == (
        client_id, scope, "access"), (
        f"the granted token's client_id matched {claims.get('client_id') == client_id}, "
        f"scope was {claims.get('scope')!r}, token_use {claims.get('token_use')!r}"
    )
    described = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"]
    assert described["ClientSecret"] == secret, "DescribeUserPoolClient no longer reports the issued secret"


def _token(tls, url: str, form: dict, *, basic: tuple[str, str] | None = None) -> tuple[int, dict]:
    """POST a form to the token endpoint; returns the status and the parsed JSON body."""
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if basic:
        pair = f"{basic[0]}:{basic[1]}".encode()
        headers["Authorization"] = "Basic " + base64.b64encode(pair).decode()
    req = urllib.request.Request(url, data=urllib.parse.urlencode(form).encode(),
                                 headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            return resp.status, _parse(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, _parse(err.read())


def _until_served(ctx, send, *, want_status: int) -> tuple[int, dict]:
    """Repeat ``send`` with backoff until it answers ``want_status``; raise when the wait runs out."""
    left = ctx.time_left()
    budget = DOMAIN_READY_TIMEOUT_S if left is None else min(DOMAIN_READY_TIMEOUT_S, left - 120)
    deadline, pause, seen = time.monotonic() + budget, 2.0, None
    while True:
        try:
            status, body = send()
            if status == want_status:
                return status, body
            seen = (status, body.get("error"))
        except (urllib.error.URLError, OSError) as exc:
            seen = type(exc).__name__
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"the prefix domain never answered HTTP {want_status} within "
                                 f"{budget:.0f}s; last answer {seen!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _parse(raw: bytes) -> dict:
    try:
        doc = json.loads(raw.decode() or "{}")
    except ValueError:
        return {"unparsed": raw[:120].decode(errors="replace")}
    return doc if isinstance(doc, dict) else {"unparsed": repr(doc)[:120]}


def _claims(jwt: str) -> dict:
    payload = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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


def _tls(verify) -> ssl.SSLContext:
    """The TLS context ``ctx.http_verify`` asks for: a CA bundle, unverified, or the default."""
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

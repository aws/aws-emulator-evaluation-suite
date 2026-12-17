"""oauth2-token-undefined-resource-server-scope-rejected."""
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

CHECK = "oauth2-token-undefined-resource-server-scope-rejected"
GROUP = "oauth2-scopes"
SERVICES = ["cognito-idp"]

# A new prefix domain is ACTIVE at once but its hostname can take several minutes to serve.
DOMAIN_READY_TIMEOUT_S = 1200.0


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A client_credentials request at /oauth2/token whose only scope is one the resource server
    does not define is refused with invalid_scope and issues no token; beside a defined, allowed
    scope the undefined one is dropped and the token's scope claim holds only the defined one."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-badscope-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    server_id = ctx.unique_name("sim2real-badscope-orders-")
    idp.create_resource_server(
        UserPoolId=pool_id, Identifier=server_id, Name="orders api",
        Scopes=[{"ScopeName": "orders.list", "ScopeDescription": "list orders"}],
    )
    defined = f"{server_id}/orders.list"
    undefined = f"{server_id}/orders.cancel"
    listed = idp.describe_resource_server(UserPoolId=pool_id, Identifier=server_id)["ResourceServer"]
    assert [s["ScopeName"] for s in listed["Scopes"]] == ["orders.list"], (
        f"the resource server defines {[s['ScopeName'] for s in listed['Scopes']]!r}"
    )

    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-badscope-app-"),
        GenerateSecret=True, AllowedOAuthFlowsUserPoolClient=True,
        AllowedOAuthFlows=["client_credentials"], AllowedOAuthScopes=[defined],
    )["UserPoolClient"]
    creds = (app["ClientId"], app["ClientSecret"])

    prefix = ctx.unique_name("sim2real-badscope-")
    idp.create_user_pool_domain(UserPoolId=pool_id, Domain=prefix)
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool_domain(UserPoolId=pool_id, Domain=prefix),
                             "ResourceNotFoundException", "InvalidParameterException"))
    token_url = _hosted(ctx, pool_id, {"token_endpoint": "/oauth2/token"})["token_endpoint"]
    tls = _tls(ctx.http_verify)

    def ask(scope: str) -> tuple[int, dict]:
        return _token(tls, token_url, {"grant_type": "client_credentials", "scope": scope}, creds)

    # Legal neighbour first; it also waits until the new hostname serves.
    status, body = _until_served(ctx, lambda: ask(defined), want_status=200)
    assert _claims(body["access_token"]).get("scope") == defined, (
        f"the defined scope's token carried scope {_claims(body['access_token']).get('scope')!r}"
    )

    status, body = ask(undefined)
    assert (status, body) == (400, {"error": "invalid_scope"}), (
        f"the undefined scope returned HTTP {status!r} with {body!r}, expected 400 invalid_scope"
    )

    # Beside a defined scope the undefined one is dropped and only the defined one is granted.
    status, body = ask(f"{defined} {undefined}")
    granted = _claims(body["access_token"]).get("scope") if "access_token" in body else None
    assert (status, granted) == (200, defined), (
        f"the undefined scope beside the defined one returned HTTP {status!r} with members "
        f"{sorted(body)!r} and scope {granted!r}, expected 200 with only the defined scope"
    )

    status, body = ask(defined)
    assert status == 200 and _claims(body["access_token"]).get("scope") == defined, (
        f"after the refusals the defined scope returned HTTP {status!r} with members {sorted(body)!r}"
    )


def _token(tls, url: str, form: dict, creds: tuple[str, str]) -> tuple[int, dict]:
    """POST a form with Basic client authentication; returns the status and the parsed body."""
    auth = base64.b64encode(f"{creds[0]}:{creds[1]}".encode()).decode()
    req = urllib.request.Request(url, data=urllib.parse.urlencode(form).encode(),
                                 method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded",
                                          "Authorization": f"Basic {auth}"})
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

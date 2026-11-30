"""oauth2-token-deleted-client-secret-rejected-while-the-added-secret-is-granted."""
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

CHECK = "oauth2-token-deleted-client-secret-rejected-while-the-added-secret-is-granted"
GROUP = "client-secret-rotation"
SERVICES = ["cognito-idp"]

# A new prefix domain reports ACTIVE before its hostname serves requests.
_DOMAIN_READY_S = 1200.0
# The hosted token endpoint sees an added or deleted secret minutes after the API call returns.
_PROPAGATE_S = 600.0
_SCOPE = "ledger.read"
_REFUSED = {"error": "invalid_client", "error_description": "invalid_client_secret"}


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A client_credentials grant at /oauth2/token accepts either of an app client's two secrets;
    after the original secret is deleted it is refused with invalid_client and issues no token,
    while the added secret is still granted an access token for the same client and scope.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-client-apps.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-m2mrot-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    server = ctx.unique_name("sim2real-m2mrot-api-")
    idp.create_resource_server(
        UserPoolId=pool_id, Identifier=server, Name="rotation api",
        Scopes=[{"ScopeName": _SCOPE, "ScopeDescription": "read the ledger"}],
    )
    scope = f"{server}/{_SCOPE}"
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="rotating-worker", GenerateSecret=True,
        AllowedOAuthFlowsUserPoolClient=True, AllowedOAuthFlows=["client_credentials"],
        AllowedOAuthScopes=[scope],
    )["UserPoolClient"]
    client_id, original = app["ClientId"], app["ClientSecret"]
    original_ids = _secret_ids(idp, pool_id, client_id)
    assert len(original_ids) == 1, f"a new secret client lists {len(original_ids)} secrets, expected 1"
    (original_id,) = original_ids

    prefix = ctx.unique_name("sim2real-m2mrot-")
    idp.create_user_pool_domain(UserPoolId=pool_id, Domain=prefix)
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool_domain(UserPoolId=pool_id, Domain=prefix),
                             "ResourceNotFoundException", "InvalidParameterException"))
    issuer = ctx.service_url(f"https://cognito-idp.{ctx.region}.amazonaws.com") + f"/{pool_id}"
    discovery = _get_json(f"{issuer}/.well-known/openid-configuration", ctx.http_verify)
    published = discovery.get("token_endpoint")
    assert isinstance(published, str) and published.endswith("/oauth2/token"), (
        f"the pool's discovery document names token_endpoint {published!r}"
    )
    token_url = ctx.endpoint_url(published)

    def grant(secret: str) -> tuple[int, dict]:
        # A new hostname can briefly resolve to no reachable address; only an HTTP answer counts.
        return _until(ctx, lambda: _token(token_url, {"grant_type": "client_credentials",
                                                      "scope": scope},
                                          client_id, secret, ctx.http_verify),
                      _DOMAIN_READY_S, lambda _s, _b: True, "an HTTP answer from the token endpoint")

    # Positive control with the only secret; it also waits until the new hostname serves.
    status, body = _until(ctx, lambda: grant(original), _DOMAIN_READY_S,
                          lambda s, _b: s == 200, "the prefix domain to grant the original secret")
    _assert_granted(body, client_id, scope, "the original secret, alone")

    added = idp.add_user_pool_client_secret(UserPoolId=pool_id, ClientId=client_id)
    added_id = added["ClientSecretDescriptor"]["ClientSecretId"]
    added_secret = added["ClientSecretDescriptor"]["ClientSecretValue"]
    status, body = _until(ctx, lambda: grant(added_secret), _PROPAGATE_S,
                          lambda s, _b: s == 200, "the added secret to be granted")
    _assert_granted(body, client_id, scope, "the added secret")
    status, body = grant(original)
    assert status == 200, f"the original secret beside a second was answered HTTP {status!r}: {body!r}"
    _assert_granted(body, client_id, scope, "the original secret, beside a second")

    idp.delete_user_pool_client_secret(UserPoolId=pool_id, ClientId=client_id,
                                       ClientSecretId=original_id)
    listed = _secret_ids(idp, pool_id, client_id)
    assert listed == {added_id}, (
        f"after deleting the original secret the client lists {len(listed)} secrets; the added "
        f"one is present: {added_id in listed}, the deleted one: {original_id in listed}"
    )

    status, body = _until(ctx, lambda: grant(original), _PROPAGATE_S,
                          lambda s, _b: s != 200, "the deleted secret to be refused")
    assert (status, body) == (400, _REFUSED), (
        f"the deleted secret was answered HTTP {status!r} with {body!r}, expected 400 {_REFUSED!r}"
    )

    # The refusal changed nothing for the surviving secret.
    status, body = grant(added_secret)
    assert status == 200, f"the added secret after the delete was answered HTTP {status!r}: {body!r}"
    _assert_granted(body, client_id, scope, "the added secret, after the delete")


def _get_json(url: str, verify) -> dict:
    """GET ``url`` and parse its JSON body."""
    with urllib.request.urlopen(url, timeout=30, context=_tls(verify)) as resp:
        return _parse(resp.read())


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _token(url: str, form: dict, client_id: str, secret: str, verify) -> tuple[int, dict]:
    """POST ``form`` with Basic client authentication; the status and the parsed JSON body."""
    basic = base64.b64encode(f"{client_id}:{secret}".encode()).decode()
    req = urllib.request.Request(
        url, data=urllib.parse.urlencode(form).encode(), method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded", "Authorization": f"Basic {basic}"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=_tls(verify)) as resp:
            return resp.status, _parse(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, _parse(err.read())


def _until(ctx, send, budget_s: float, done, what: str) -> tuple[int, dict]:
    """Repeat ``send`` with backoff until ``done(status, body)``; raise when the wait runs out."""
    left = ctx.time_left()
    budget = budget_s if left is None else min(budget_s, left - 120)
    deadline, pause, seen = time.monotonic() + budget, 1.0, None
    while True:
        try:
            status, body = send()
            if done(status, body):
                return status, body
            seen = (status, body.get("error"), body.get("error_description"))
        except (urllib.error.URLError, OSError) as exc:
            seen = f"{type(exc).__name__}: {getattr(exc, 'reason', exc)}"
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"waited {budget:.0f}s for {what}; last answer {seen!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)  # poll-interval: a new hostname takes minutes to serve


def _assert_granted(body: dict, client_id: str, scope: str, what: str) -> None:
    token = body.get("access_token")
    assert isinstance(token, str), f"{what} was granted without an access_token: {sorted(body)!r}"
    claims = _claims(token)
    assert (claims.get("client_id"), claims.get("scope"), claims.get("token_use")) == (
        client_id, scope, "access"), (
        f"the token granted for {what} names the client: {claims.get('client_id') == client_id}, "
        f"scope {claims.get('scope')!r}, token_use {claims.get('token_use')!r}"
    )


def _secret_ids(idp, pool_id: str, client_id: str) -> set[str]:
    ids, token = set(), None
    while True:
        kwargs = {"UserPoolId": pool_id, "ClientId": client_id}
        if token:
            kwargs["NextToken"] = token
        page = idp.list_user_pool_client_secrets(**kwargs)
        ids |= {s["ClientSecretId"] for s in page.get("ClientSecrets", [])}
        token = page.get("NextToken")
        if not token:
            return ids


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


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

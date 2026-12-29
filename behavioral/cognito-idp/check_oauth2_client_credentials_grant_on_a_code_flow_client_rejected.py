"""oauth2-client-credentials-grant-on-a-code-flow-client-rejected."""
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

CHECK = "oauth2-client-credentials-grant-on-a-code-flow-client-rejected"
GROUP = "oauth2-grants"
SERVICES = ["cognito-idp"]

SERVE_WAIT_S = 900.0
SCOPE_NAME = "items.read"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """/oauth2/token refuses a client_credentials grant from a secret-holding app client whose
    AllowedOAuthFlows hold only code, with 400 invalid_grant and no token; once the client
    allows client_credentials, the same request is granted the client's custom scope."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-ccgrant-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"CreateUserPool returned an Id of length {len(pool_id)!r} not shaped <region>_<alphanumerics>"
    )

    api_id = ctx.unique_name("sim2real-ccgrant-api-")
    idp.create_resource_server(UserPoolId=pool_id, Identifier=api_id, Name="inventory",
                               Scopes=[{"ScopeName": SCOPE_NAME, "ScopeDescription": "read items"}])
    ctx.on_cleanup(_teardown(lambda: idp.delete_resource_server(UserPoolId=pool_id,
                                                                Identifier=api_id),
                             "ResourceNotFoundException"))
    scope = f"{api_id}/{SCOPE_NAME}"

    machine = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="machine", GenerateSecret=True,
        AllowedOAuthFlowsUserPoolClient=True, AllowedOAuthFlows=["client_credentials"],
        AllowedOAuthScopes=[scope],
    )["UserPoolClient"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool_client(
        UserPoolId=pool_id, ClientId=machine["ClientId"]), "ResourceNotFoundException"))
    _assert_client_shape(machine)

    web = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="web", GenerateSecret=True,
        AllowedOAuthFlowsUserPoolClient=True, AllowedOAuthFlows=["code"],
        AllowedOAuthScopes=[scope], CallbackURLs=["https://example.com"],
        SupportedIdentityProviders=["COGNITO"],
    )["UserPoolClient"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool_client(
        UserPoolId=pool_id, ClientId=web["ClientId"]), "ResourceNotFoundException"))
    _assert_client_shape(web)
    assert web["ClientId"] != machine["ClientId"], "the two app clients were given the same ClientId"

    prefix = ctx.unique_name("sim2real-ccgrant-")
    idp.create_user_pool_domain(UserPoolId=pool_id, Domain=prefix)
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool_domain(UserPoolId=pool_id, Domain=prefix),
                             "ResourceNotFoundException"))

    _domain_active(ctx, idp, prefix)
    tls = _tls(ctx.http_verify)
    token_url = _token_endpoint(ctx, tls, pool_id)
    form = {"grant_type": "client_credentials", "scope": scope}

    # The client allowed the grant is served once the new domain answers.
    status, body = _await_status(ctx, lambda: _ask(tls, token_url, form, machine), 200,
                                 lambda answer: True)
    claims = _claims(body["access_token"])
    assert (claims.get("client_id"), claims.get("scope")) == (machine["ClientId"], scope), (
        f"the client_credentials client's token carried client_id/scope "
        f"{(claims.get('client_id'), claims.get('scope'))!r}"
    )

    status, body = _ask(tls, token_url, form, web)
    assert (status, body) == (400, {"error": "invalid_grant"}), (
        f"a client_credentials grant from the code-flow client answered HTTP {status!r} {body!r}, "
        "expected 400 invalid_grant and no token"
    )
    flows = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=web["ClientId"])[
        "UserPoolClient"]["AllowedOAuthFlows"]
    assert flows == ["code"], f"the refused client's AllowedOAuthFlows read back as {flows!r}"

    idp.update_user_pool_client(
        UserPoolId=pool_id, ClientId=web["ClientId"], ClientName="web",
        AllowedOAuthFlowsUserPoolClient=True, AllowedOAuthFlows=["client_credentials"],
        AllowedOAuthScopes=[scope],
    )
    # The client change reaches the token endpoint asynchronously; only the same refusal is waited on.
    status, body = _await_status(ctx, lambda: _ask(tls, token_url, form, web), 200,
                                 lambda answer: answer == (400, {"error": "invalid_grant"}))
    claims = _claims(body["access_token"])
    assert (claims.get("client_id"), claims.get("scope")) == (web["ClientId"], scope), (
        f"after allowing client_credentials the client's token carried client_id/scope "
        f"{(claims.get('client_id'), claims.get('scope'))!r}"
    )
    assert "refresh_token" not in body and "id_token" not in body, (
        f"a client_credentials grant returned members {sorted(body)!r}"
    )


def _assert_client_shape(client: dict) -> None:
    """A ClientId of 1 to 128 word characters and a generated secret of 24 to 64, per the model."""
    cid, secret = client.get("ClientId"), client.get("ClientSecret")
    assert isinstance(cid, str) and re.fullmatch(r"[\w+]{1,128}", cid), (
        f"CreateUserPoolClient returned a ClientId of type {type(cid).__name__}, length "
        f"{len(cid) if isinstance(cid, str) else None!r}"
    )
    assert isinstance(secret, str) and re.fullmatch(r"[\w+]{24,64}", secret), (
        f"CreateUserPoolClient with GenerateSecret returned a ClientSecret of type "
        f"{type(secret).__name__}, length {len(secret) if isinstance(secret, str) else None!r}"
    )


def _ask(tls, url: str, fields: dict, client: dict) -> tuple[int | None, dict]:
    """POST a token request authenticated with the client's id and secret as HTTP Basic."""
    pair = f"{client['ClientId']}:{client['ClientSecret']}".encode()
    req = urllib.request.Request(
        url, data=urllib.parse.urlencode(fields).encode(), method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "Authorization": "Basic " + base64.b64encode(pair).decode()},
    )
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            return resp.status, _json(resp.read())
    except urllib.error.HTTPError as err:
        return err.code, _json(err.read())
    except (urllib.error.URLError, OSError) as exc:
        return None, {"unanswered": f"{type(exc).__name__}: {exc}"[:160]}


def _json(raw: bytes) -> dict:
    try:
        doc = json.loads(raw.decode() or "{}")
    except ValueError:
        return {"non_json": raw[:120].decode(errors="replace")}
    return doc if isinstance(doc, dict) else {"non_object": repr(doc)[:120]}


def _await_status(ctx, send, want: int, retryable) -> tuple[int, dict]:
    """Send until the answer has status ``want``. No answer at all is retried, and so is an
    answer ``retryable`` accepts; any other answer raises at once."""
    left = ctx.time_left()
    cap = SERVE_WAIT_S if left is None else max(5.0, min(SERVE_WAIT_S, left - 60))
    deadline, pause, last = time.monotonic() + cap, 1.0, None
    while True:
        status, body = send()
        if status == want:
            return status, body
        last = (status, body)
        if status is not None and not retryable(last):
            raise AssertionError(f"the token endpoint answered HTTP {status!r} {body!r}, "
                                 f"expected {want}")
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"no HTTP {want} from the token endpoint within {cap:.0f}s; "
                                 f"last answer {last!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _domain_active(ctx, idp, prefix: str) -> None:
    """Poll the domain until it reports ACTIVE, so its hostname is not looked up before it exists."""
    left = ctx.time_left()
    cap = SERVE_WAIT_S if left is None else max(5.0, min(SERVE_WAIT_S, left - 90))
    deadline, status = time.monotonic() + cap, None
    while True:
        status = idp.describe_user_pool_domain(Domain=prefix)["DomainDescription"].get("Status")
        if status == "ACTIVE":
            return
        if time.monotonic() + 2 > deadline:
            raise AssertionError(f"the prefix domain was still {status!r} after {cap:.0f}s")
        time.sleep(2)


def _claims(jwt: str) -> dict:
    """The JWT's payload, decoded without verification."""
    part = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))


def _token_endpoint(ctx, tls, pool_id: str) -> str:
    """The token_endpoint the pool's OpenID discovery document publishes, to dial."""
    issuer = ctx.service_url(f"https://cognito-idp.{ctx.region}.amazonaws.com") + f"/{pool_id}"
    with urllib.request.urlopen(f"{issuer}/.well-known/openid-configuration", timeout=30,
                                context=tls) as resp:
        doc = json.loads(resp.read().decode())
    published = doc.get("token_endpoint")
    assert isinstance(doc.get("issuer"), str) and doc["issuer"].endswith(f"/{pool_id}"), (
        "the discovery document's issuer does not end with the pool's Id"
    )
    assert isinstance(published, str) and published.endswith("/oauth2/token"), (
        f"the discovery document names token_endpoint {published!r}"
    )
    return ctx.endpoint_url(published)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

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

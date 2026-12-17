"""oauth2-client-credentials-token-carries-resource-server-scopes."""
from __future__ import annotations

import base64
import hashlib
import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oauth2-client-credentials-token-carries-resource-server-scopes"
GROUP = "oauth2-scopes"
SERVICES = ["cognito-idp"]

# A new prefix domain is ACTIVE at once but its hostname can take several minutes to serve.
DOMAIN_READY_TIMEOUT_S = 1200.0
# DER prefix of the SHA-256 DigestInfo inside an RSASSA-PKCS1-v1_5 signature (RFC 8017, 9.2).
SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A client_credentials grant at /oauth2/token with no scope issues an RS256 access token whose
    scope claim is every resource-server scope the app client allows and that verifies against the
    pool's JWKS; a narrower request gets only that scope, and removing an allowed scope drops it."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-m2mscope-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    server_id = ctx.unique_name("sim2real-m2mscope-ledger-")
    idp.create_resource_server(
        UserPoolId=pool_id, Identifier=server_id, Name="ledger api",
        Scopes=[{"ScopeName": "entries.read", "ScopeDescription": "read ledger entries"},
                {"ScopeName": "entries.write", "ScopeDescription": "post ledger entries"}],
    )
    read, write = f"{server_id}/entries.read", f"{server_id}/entries.write"
    app_name = ctx.unique_name("sim2real-m2mscope-app-")
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=app_name, GenerateSecret=True,
        AllowedOAuthFlowsUserPoolClient=True, AllowedOAuthFlows=["client_credentials"],
        AllowedOAuthScopes=[read, write],
    )["UserPoolClient"]
    client_id, creds = app["ClientId"], (app["ClientId"], app["ClientSecret"])

    prefix = ctx.unique_name("sim2real-m2mscope-")
    idp.create_user_pool_domain(UserPoolId=pool_id, Domain=prefix)
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool_domain(UserPoolId=pool_id, Domain=prefix),
                             "ResourceNotFoundException", "InvalidParameterException"))
    token_url = _hosted(ctx, pool_id, {"token_endpoint": "/oauth2/token"})["token_endpoint"]
    tls = _tls(ctx.http_verify)

    def grant(**extra) -> tuple[int, dict]:
        return _token(token_url, {"grant_type": "client_credentials", **extra}, creds, tls)

    status, body = _until_served(ctx, grant, want_status=200)
    assert sorted(body) == ["access_token", "expires_in", "token_type"], (
        f"a client_credentials grant returned members {sorted(body)!r}; no id or refresh token is issued"
    )
    assert (body["token_type"], body["expires_in"]) == ("Bearer", 3600), (
        f"token_type/expires_in were {body['token_type']!r}/{body['expires_in']!r}, expected Bearer/3600"
    )
    header, claims = _segment(body["access_token"], 0), _segment(body["access_token"], 1)
    assert set(claims["scope"].split(" ")) == {read, write}, (
        f"with no scope requested the token's scope claim was {claims['scope']!r}, "
        "expected both allowed resource-server scopes"
    )
    assert (claims["token_use"], claims["client_id"], claims["sub"]) == ("access", client_id, client_id), (
        f"token_use was {claims.get('token_use')!r}; client_id and sub equal to the app client id: "
        f"{claims.get('client_id') == client_id}, {claims.get('sub') == client_id}"
    )
    assert "username" not in claims, f"a machine token carried a username claim: {sorted(claims)!r}"
    assert claims["exp"] - claims["iat"] == 3600, f"token lifetime was {claims['exp'] - claims['iat']!r}s"

    # The signature verifies against the signing key the pool publishes, found by the token's kid.
    issuer = f"{idp.meta.endpoint_url.rstrip('/')}/{pool_id}"
    assert claims["iss"] == issuer, "the token's iss is not the pool's issuer at the API endpoint"
    assert header["alg"] == "RS256", f"the token header alg was {header.get('alg')!r}"
    with urllib.request.urlopen(f"{issuer}/.well-known/jwks.json", timeout=30, context=tls) as resp:
        keys = {k["kid"]: k for k in json.loads(resp.read())["keys"]}
    assert header["kid"] in keys, f"the token's kid is not among the pool's {len(keys)} published keys"
    assert _rs256_valid(body["access_token"], keys[header["kid"]]), (
        "the access token's RS256 signature does not verify against the pool's published key"
    )

    status, body = grant(scope=write)
    assert status == 200, f"a request for {write!r} alone returned HTTP {status!r}: {body!r}"
    assert _segment(body["access_token"], 1)["scope"] == write, (
        f"a request for one scope got scope {_segment(body['access_token'], 1)['scope']!r}"
    )

    # Withdrawing an allowed scope changes what an unscoped grant issues.
    idp.update_user_pool_client(
        UserPoolId=pool_id, ClientId=client_id, ClientName=app_name,
        AllowedOAuthFlowsUserPoolClient=True, AllowedOAuthFlows=["client_credentials"],
        AllowedOAuthScopes=[read],
    )
    allowed = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)["UserPoolClient"]
    assert allowed["AllowedOAuthScopes"] == [read], (
        f"the updated client allows {allowed['AllowedOAuthScopes']!r}"
    )
    status, body = _until_served(
        ctx, lambda: _narrowed(grant(), read), want_status=200)
    assert _segment(body["access_token"], 1)["scope"] == read, "the narrowed grant's scope changed"


def _narrowed(answer: tuple[int, dict], scope: str) -> tuple[int, dict]:
    """Pass a granted answer through only once its scope claim is exactly ``scope``."""
    status, body = answer
    if status == 200 and _segment(body["access_token"], 1)["scope"] != scope:
        return 0, {"error": "scope still " + _segment(body["access_token"], 1)["scope"]}
    return status, body


def _token(url: str, form: dict, creds: tuple[str, str], tls) -> tuple[int, dict]:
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


def _b64url(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _segment(jwt: str, index: int) -> dict:
    return json.loads(_b64url(jwt.split(".")[index]))


def _rs256_valid(jwt: str, jwk: dict) -> bool:
    """Verify an RS256 JWS against an RSA JWK with the PKCS#1 v1.5 encoding, in pure Python."""
    signed, _, sig = jwt.rpartition(".")
    n = int.from_bytes(_b64url(jwk["n"]), "big")
    e = int.from_bytes(_b64url(jwk["e"]), "big")
    size = (n.bit_length() + 7) // 8
    recovered = pow(int.from_bytes(_b64url(sig), "big"), e, n).to_bytes(size, "big")
    tail = SHA256_DIGEST_INFO + hashlib.sha256(signed.encode()).digest()
    return recovered == b"\x00\x01" + b"\xff" * (size - len(tail) - 3) + b"\x00" + tail


def _parse(raw: bytes) -> dict:
    try:
        doc = json.loads(raw.decode() or "{}")
    except ValueError:
        return {"unparsed": raw[:120].decode(errors="replace")}
    return doc if isinstance(doc, dict) else {"unparsed": repr(doc)[:120]}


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

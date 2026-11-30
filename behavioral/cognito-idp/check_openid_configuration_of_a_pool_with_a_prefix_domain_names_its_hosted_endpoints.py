"""openid-configuration-of-a-pool-with-a-prefix-domain-names-its-hosted-endpoints."""
from __future__ import annotations

import base64
import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "openid-configuration-of-a-pool-with-a-prefix-domain-names-its-hosted-endpoints"
GROUP = "hosted-ui"
SERVICES = ["cognito-idp"]

# A new prefix domain reports ACTIVE before its host resolves and serves; this bounds that wait.
DOMAIN_READY_TIMEOUT_S = 1200.0
HOSTED_PATHS = {
    "authorization_endpoint": "/oauth2/authorize",
    "token_endpoint": "/oauth2/token",
    "userinfo_endpoint": "/oauth2/userInfo",
    "revocation_endpoint": "/oauth2/revoke",
    "end_session_endpoint": "/logout",
}


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Once a pool has a prefix domain, its openid-configuration names that domain's OAuth endpoints
    under the issuer it is served from, and the token endpoint it names issues tokens for that issuer.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/token-endpoint.html"""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-oidc-domain-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    server = ctx.unique_name("sim2real-oidc-api-")
    idp.create_resource_server(UserPoolId=pool_id, Identifier=server, Name=server,
                               Scopes=[{"ScopeName": "read", "ScopeDescription": "read access"}])
    ctx.on_cleanup(_teardown(lambda: idp.delete_resource_server(UserPoolId=pool_id,
                                                                Identifier=server),
                             "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-oidc-m2m-"), GenerateSecret=True,
        AllowedOAuthFlows=["client_credentials"], AllowedOAuthScopes=[f"{server}/read"],
        AllowedOAuthFlowsUserPoolClient=True,
    )["UserPoolClient"]
    prefix = ctx.unique_name("sim2real-oidc-domain-")
    idp.create_user_pool_domain(Domain=prefix, UserPoolId=pool_id, ManagedLoginVersion=1)
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool_domain(Domain=prefix, UserPoolId=pool_id),
                             "ResourceNotFoundException", "InvalidParameterException"))
    tls = _tls(ctx.http_verify)

    issuer_url = ctx.service_url(f"https://cognito-idp.{ctx.region}.amazonaws.com") + f"/{pool_id}"
    status, kind, body = _http(tls, "GET", f"{issuer_url}/.well-known/openid-configuration")
    assert (status, kind) == (200, "application/json"), (
        f"openid-configuration answered HTTP {status} as {kind!r}"
    )
    doc = json.loads(body)
    assert doc.get("issuer") == issuer_url, (
        "the issuer is not the URL its discovery document is served under: "
        f"same host {urllib.parse.urlsplit(str(doc.get('issuer'))).netloc == urllib.parse.urlsplit(issuer_url).netloc!r}"
    )
    hosted = {field: urllib.parse.urlsplit(str(doc.get(field))) for field in HOSTED_PATHS}
    paths = {field: url.path for field, url in hosted.items()}
    assert paths == HOSTED_PATHS, f"the hosted endpoints' paths were {paths!r}"
    hosts = {url.netloc for url in hosted.values()}
    schemes = {url.scheme for url in hosted.values()}
    assert len(hosts) == 1 and schemes == {"https"}, (
        f"the hosted endpoints span {len(hosts)} hosts with schemes {sorted(schemes)!r}"
    )
    host = hosts.pop()
    assert host.split(".")[0] == prefix and host != urllib.parse.urlsplit(issuer_url).netloc, (
        "the hosted endpoints are not on the pool's prefix domain: first label matches "
        f"{host.split('.')[0] == prefix!r}"
    )

    token_url = ctx.endpoint_url(doc["token_endpoint"])
    basic = base64.b64encode(f"{app['ClientId']}:{app['ClientSecret']}".encode()).decode()
    form = {"grant_type": "client_credentials", "scope": f"{server}/read"}
    budget = min(DOMAIN_READY_TIMEOUT_S, max(60.0, (ctx.time_left() or 1500.0) - 180.0))
    deadline = time.monotonic() + budget
    while True:
        try:
            status, _, body = _http(tls, "POST", token_url, form=form,
                                    headers={"Authorization": f"Basic {basic}"})
            if status == 200:
                break
            last = f"HTTP {status} {body[:160]!r}"
        except (urllib.error.URLError, OSError) as exc:
            last = type(exc).__name__
        if time.monotonic() > deadline:
            raise AssertionError(f"the discovered token endpoint never issued a token in "
                                 f"{budget:.0f}s; last answer {last}")
        time.sleep(2)
    tokens = json.loads(body)
    assert sorted(tokens) == ["access_token", "expires_in", "token_type"], (
        f"a client-credentials grant returned members {sorted(tokens)!r}"
    )
    claims = _jwt_claims(tokens["access_token"])
    seen = (claims.get("iss"), claims.get("client_id"), claims.get("scope"),
            claims.get("token_use"))
    want = (issuer_url, app["ClientId"], f"{server}/read", "access")
    assert seen == want, (
        f"the issued token's iss, client_id, scope and token_use matched {[a == b for a, b in zip(seen, want)]!r}; "
        f"scope {seen[2]!r}, token_use {seen[3]!r}"
    )


def _http(tls, method: str, url: str, *, form: dict | None = None, headers: dict | None = None):
    """(status, media type, body) of one unsigned HTTPS request; an error status is an answer."""
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    if data is not None:
        req.add_header("Content-Type", "application/x-www-form-urlencoded")
    for attempt in range(10):
        try:
            with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
                return resp.status, resp.headers.get_content_type(), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.headers.get_content_type(), exc.read()
        except urllib.error.URLError as exc:
            # A new domain's name resolves intermittently at first; nothing was sent yet.
            if not isinstance(exc.reason, socket.gaierror) or attempt == 9:
                raise
            time.sleep(min(20.0, 2.0 * 1.5 ** attempt))


def _tls(verify) -> ssl.SSLContext:
    """The TLS context ``ctx.http_verify`` asks for: a CA bundle path, unverified, or the default."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _jwt_claims(token: str) -> dict:
    """The payload of a compact JWT, unverified."""
    segments = token.split(".")
    assert len(segments) == 3, f"a token had {len(segments)} segments, expected 3"
    payload = segments[1] + "=" * (-len(segments[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

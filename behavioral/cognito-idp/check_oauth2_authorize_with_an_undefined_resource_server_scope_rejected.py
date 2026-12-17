"""oauth2-authorize-with-an-undefined-resource-server-scope-rejected."""
from __future__ import annotations

import json
import re
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oauth2-authorize-with-an-undefined-resource-server-scope-rejected"
GROUP = "oauth2-scopes"
SERVICES = ["cognito-idp"]

CALLBACK = "https://example.com/cb"
STATE = "st-4711"
# A new prefix domain answers its API as ACTIVE well before its hostname serves requests.
DOMAIN_WAIT_CAP_S = 1200.0


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """/oauth2/authorize asking only for a scope the resource server does not define redirects to
    the listed callback with error=invalid_scope and the state, never to the sign-in page, while
    the resource server's defined scope on the same app client is sent on to /login.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authorization-endpoint.html"""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-azscope-pool-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_forget(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                           "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"the pool id ({len(pool_id)} chars) does not read <region>_<alphanumerics>"
    )

    server = ctx.unique_name("sim2real-azscope-ledger-")
    idp.create_resource_server(
        UserPoolId=pool_id, Identifier=server, Name="ledger",
        Scopes=[{"ScopeName": "entries.read", "ScopeDescription": "read ledger entries"}],
    )
    defined, undefined = f"{server}/entries.read", f"{server}/entries.purge"
    names = [s["ScopeName"] for s in idp.describe_resource_server(
        UserPoolId=pool_id, Identifier=server)["ResourceServer"]["Scopes"]]
    assert names == ["entries.read"], f"the resource server defines scopes {names!r}"

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-azscope-app-"),
        AllowedOAuthFlowsUserPoolClient=True, AllowedOAuthFlows=["code"],
        AllowedOAuthScopes=["openid", defined], CallbackURLs=[CALLBACK],
        SupportedIdentityProviders=["COGNITO"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), (
        f"the client id ({len(client_id)} chars) is not a word-character string"
    )

    prefix = ctx.unique_name("sim2real-azscope-")
    idp.create_user_pool_domain(UserPoolId=pool_id, Domain=prefix, ManagedLoginVersion=1)
    ctx.on_cleanup(_forget(lambda: idp.delete_user_pool_domain(UserPoolId=pool_id, Domain=prefix),
                           "ResourceNotFoundException", "InvalidParameterException"))
    authorize_url = _hosted(ctx, pool_id, {"authorization_endpoint": "/oauth2/authorize"})[
        "authorization_endpoint"]
    origin = authorize_url.removesuffix("/oauth2/authorize")
    opener = _opener(ctx.http_verify)

    def authorize(scope: str) -> tuple[int, urllib.parse.SplitResult]:
        query = urllib.parse.urlencode({"response_type": "code", "client_id": client_id,
                                        "redirect_uri": CALLBACK, "scope": scope,
                                        "state": STATE})
        status, location = _get(opener, f"{origin}/oauth2/authorize?{query}")
        return status, urllib.parse.urlsplit(location)

    # The defined scope is the control, and polling it waits for the hostname to serve.
    status, sent = _ready(ctx, lambda: authorize(defined))
    carried = urllib.parse.parse_qs(sent.query)
    assert (carried.get("client_id"), carried.get("scope")) == ([client_id], [defined]), (
        f"the defined scope reached /login carrying scope {carried.get('scope')!r} and client "
        f"match {carried.get('client_id') == [client_id]}"
    )

    status, refused = authorize(undefined)
    back = f"{refused.scheme}://{refused.netloc}{refused.path}"
    error = {k: v for k, v in urllib.parse.parse_qs(refused.query).items()}
    assert (status, back, error) == (302, CALLBACK, {"error": ["invalid_scope"],
                                                     "error_description": ["invalid_scope"],
                                                     "state": [STATE]}), (
        f"an undefined scope answered HTTP {status} toward {back!r} with query {error!r}, "
        f"expected 302 to the callback with error=invalid_scope and the state"
    )

    # The refusal changed nothing: the defined scope still goes on to sign-in.
    status, again = authorize(defined)
    assert (status, again.path) == (302, "/login"), (
        f"after the refusal the defined scope answered HTTP {status} toward {again.path!r}"
    )


class _Keep(urllib.request.HTTPRedirectHandler):
    """Return a redirect to the caller instead of following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener(verify):
    """A urllib opener that verifies TLS as ``ctx.http_verify`` asks and follows no redirect."""
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=_tls(verify)), _Keep)


def _tls(verify) -> ssl.SSLContext:
    """The SSL context ``ctx.http_verify`` names: unverified, a CA bundle path, or the default."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(opener, url: str) -> tuple[int, str]:
    """GET ``url`` once: (status, Location header or '')."""
    for attempt in range(6):
        try:
            with opener.open(url, timeout=30) as resp:
                return resp.status, resp.headers.get("Location") or ""
        except urllib.error.HTTPError as err:
            return err.code, err.headers.get("Location") or ""
        except urllib.error.URLError as err:
            # The new name can drop out of DNS between answers; the request was never sent.
            if not isinstance(err.reason, socket.gaierror) or attempt == 5:
                raise
            time.sleep(2.0 * 2 ** attempt)
    raise AssertionError("unreachable")


def _ready(ctx, authorize):
    """The first of two consecutive answers that redirect to /login; raise when time runs out."""
    left = ctx.time_left()
    budget = DOMAIN_WAIT_CAP_S if left is None else max(60.0, min(DOMAIN_WAIT_CAP_S, left - 120))
    deadline, streak, first, last = time.monotonic() + budget, 0, None, "nothing"
    while True:
        try:
            status, where = authorize()
            if (status, where.path) == (302, "/login"):
                streak, first = streak + 1, first or (status, where)
                if streak == 2:
                    return first
            else:
                streak, first, last = 0, None, f"HTTP {status} toward {where.path!r}"
        except (urllib.error.URLError, OSError) as exc:
            streak, first, last = 0, None, type(exc).__name__
        if time.monotonic() > deadline:
            raise AssertionError(f"the hosted domain never redirected to /login in "
                                 f"{budget:.0f}s; last answer {last}")
        time.sleep(2)


def _forget(delete, *gone: str):
    """A cleanup calling ``delete``; only the codes in ``gone`` count as already deleted."""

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

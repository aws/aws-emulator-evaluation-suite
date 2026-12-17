"""hosted-ui-authorize-with-a-near-match-of-the-listed-callback-rejected."""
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

CHECK = "hosted-ui-authorize-with-a-near-match-of-the-listed-callback-rejected"
GROUP = "hosted-ui"
SERVICES = ["cognito-idp"]

LISTED = "https://example.com/app/return"
# A trailing slash alone is not a near match: AWS sends it on as a listed callback.
SLASHED = "https://example.com/app/return/"
NEAR = {
    "added query": "https://example.com/app/return?from=mail",
    "path case": "https://example.com/app/Return",
    "parent path": "https://example.com/app",
}
# A new prefix domain answers its API as ACTIVE well before its hostname serves requests.
DOMAIN_WAIT_CAP_S = 1200.0


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An added query, a changed path case or the parent path of the listed callback each send
    /oauth2/authorize to the domain's /error page with redirect_mismatch, while the listed URL and
    the same URL with a trailing slash are sent on to /login carrying the redirect_uri as sent.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authorization-endpoint.html"""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-nearcb-pool-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_unmake(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                           "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"the pool id ({len(pool_id)} chars) does not read <region>_<alphanumerics>"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-nearcb-app-"),
        AllowedOAuthFlowsUserPoolClient=True, AllowedOAuthFlows=["code"],
        AllowedOAuthScopes=["openid", "email"], CallbackURLs=[LISTED],
        SupportedIdentityProviders=["COGNITO"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), (
        f"the client id ({len(client_id)} chars) is not a word-character string"
    )

    prefix = ctx.unique_name("sim2real-nearcb-")
    idp.create_user_pool_domain(UserPoolId=pool_id, Domain=prefix, ManagedLoginVersion=1)
    ctx.on_cleanup(_unmake(lambda: idp.delete_user_pool_domain(UserPoolId=pool_id, Domain=prefix),
                           "ResourceNotFoundException", "InvalidParameterException"))
    authorize_url = _hosted(ctx, pool_id, {"authorization_endpoint": "/oauth2/authorize"})[
        "authorization_endpoint"]
    origin = authorize_url.removesuffix("/oauth2/authorize")
    opener = _opener(ctx.http_verify)

    def authorize(redirect_uri: str) -> tuple[int, urllib.parse.SplitResult]:
        query = urllib.parse.urlencode({"response_type": "code", "client_id": client_id,
                                        "redirect_uri": redirect_uri, "scope": "openid"})
        status, location = _get(opener, f"{origin}/oauth2/authorize?{query}")
        return status, urllib.parse.urlsplit(location)

    status, sent = _ready(ctx, lambda: authorize(LISTED))
    assert urllib.parse.parse_qs(sent.query).get("redirect_uri") == [LISTED], (
        f"the listed callback reached /login carrying redirect_uri "
        f"{urllib.parse.parse_qs(sent.query).get('redirect_uri')!r}"
    )

    status, slashed = authorize(SLASHED)
    carried = urllib.parse.parse_qs(slashed.query).get("redirect_uri")
    assert (status, slashed.path, carried) == (302, "/login", [SLASHED]), (
        f"the listed callback with a trailing slash answered HTTP {status} toward "
        f"{slashed.path!r} carrying redirect_uri {carried!r}"
    )

    own = urllib.parse.urlsplit(origin).netloc
    want = (302, own, "/error", {"error": ["redirect_mismatch"], "client_id": [client_id]})
    seen = {}
    for label, uri in NEAR.items():
        status, where = authorize(uri)
        seen[label] = (status, where.netloc, where.path, urllib.parse.parse_qs(where.query))
    wrong = {label: (s, host == own, path, sorted(q), q.get("error"))
             for label, (s, host, path, q) in seen.items() if (s, host, path, q) != want}
    assert not wrong, (
        f"near matches not refused as 302 /error redirect_mismatch on the hosted domain "
        f"(status, same host, path, members, error): {wrong!r}"
    )

    # The refusals changed nothing: the listed URL still goes on, and the client lists only it.
    status, again = authorize(LISTED)
    assert (status, again.path) == (302, "/login"), (
        f"after the refusals the listed callback answered HTTP {status} toward {again.path!r}"
    )
    listed = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)[
        "UserPoolClient"]["CallbackURLs"]
    assert listed == [LISTED], f"the app client now lists callbacks {listed!r}"


class _Hold(urllib.request.HTTPRedirectHandler):
    """Hand a redirect back unfollowed: its Location is what is graded."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _opener(verify):
    """An opener verifying TLS the way ``ctx.http_verify`` says, following no redirect."""
    return urllib.request.build_opener(urllib.request.HTTPSHandler(context=_tls(verify)), _Hold)


def _tls(verify) -> ssl.SSLContext:
    """The SSL context ``ctx.http_verify`` names: unverified, a CA bundle path, or the default."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(opener, url: str) -> tuple[int, str]:
    """One GET: the status and the Location header ('' when absent)."""
    for attempt in range(6):
        try:
            with opener.open(url, timeout=30) as resp:
                return resp.status, resp.headers.get("Location") or ""
        except urllib.error.HTTPError as err:
            return err.code, err.headers.get("Location") or ""
        except urllib.error.URLError as err:
            # A fresh hostname can fail to resolve between answers; nothing was sent.
            if not isinstance(err.reason, socket.gaierror) or attempt == 5:
                raise
            time.sleep(2.0 * 2 ** attempt)
    raise AssertionError("unreachable")


def _ready(ctx, authorize):
    """Poll until two answers in a row redirect to /login; return the first of them."""
    left = ctx.time_left()
    budget = DOMAIN_WAIT_CAP_S if left is None else max(60.0, min(DOMAIN_WAIT_CAP_S, left - 120))
    deadline, run_of, first, last = time.monotonic() + budget, 0, None, "nothing"
    while True:
        try:
            status, where = authorize()
            if (status, where.path) == (302, "/login"):
                run_of, first = run_of + 1, first or (status, where)
                if run_of == 2:
                    return first
            else:
                run_of, first, last = 0, None, f"HTTP {status} toward {where.path!r}"
        except (urllib.error.URLError, OSError) as exc:
            run_of, first, last = 0, None, type(exc).__name__
        if time.monotonic() > deadline:
            raise AssertionError(f"the hosted domain never sent the listed callback to /login "
                                 f"in {budget:.0f}s; last answer {last}")
        time.sleep(2)


def _unmake(delete, *gone: str):
    """A cleanup calling ``delete``; any code outside ``gone`` raises."""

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

"""hosted-ui-authorize-with-an-unlisted-redirect-uri-rejected."""
from __future__ import annotations

import errno
import http.cookiejar
import json
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-ui-authorize-with-an-unlisted-redirect-uri-rejected"
GROUP = "hosted-ui"
SERVICES = ["cognito-idp"]

LISTED = "https://example.com/listed"
UNLISTED = "https://example.com/not-listed"
# A new prefix domain reports ACTIVE before its host resolves and serves; this bounds that wait.
DOMAIN_READY_TIMEOUT_S = 1200.0


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """/oauth2/authorize with a redirect_uri the app client does not list never sends the browser
    there: it redirects to the domain's error page with redirect_mismatch until the URL is listed.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authorization-endpoint.html"""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-hui-mismatch-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    app = {"UserPoolId": pool_id, "ClientName": ctx.unique_name("sim2real-hui-mismatch-app-"),
           "AllowedOAuthFlows": ["code"], "AllowedOAuthScopes": ["openid"],
           "AllowedOAuthFlowsUserPoolClient": True, "SupportedIdentityProviders": ["COGNITO"]}
    client_id = idp.create_user_pool_client(**app, CallbackURLs=[LISTED])["UserPoolClient"][
        "ClientId"]
    prefix = ctx.unique_name("sim2real-hui-mismatch-")
    idp.create_user_pool_domain(Domain=prefix, UserPoolId=pool_id, ManagedLoginVersion=1)
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool_domain(Domain=prefix, UserPoolId=pool_id),
                             "ResourceNotFoundException", "InvalidParameterException"))

    authorize_url = _hosted(ctx, pool_id, {"authorization_endpoint": "/oauth2/authorize"})[
        "authorization_endpoint"]
    origin = authorize_url.removesuffix("/oauth2/authorize")
    browser = _Browser(origin, ctx.http_verify)
    budget = min(DOMAIN_READY_TIMEOUT_S, max(60.0, (ctx.time_left() or 1500.0) - 180.0))

    def authorize(redirect_uri: str) -> tuple[int, urllib.parse.SplitResult]:
        query = urllib.parse.urlencode({"response_type": "code", "client_id": client_id,
                                        "redirect_uri": redirect_uri, "scope": "openid"})
        status, headers, _ = browser.send("GET", f"/oauth2/authorize?{query}")
        return status, urllib.parse.urlsplit(headers.get("Location") or "")

    warm = urllib.parse.urlencode({"response_type": "code", "client_id": client_id,
                                   "redirect_uri": LISTED})
    _until_served(browser, f"/login?{warm}", budget)

    status, control = authorize(LISTED)
    assert (status, control.path) == (302, "/login"), (
        f"authorize with the listed callback answered HTTP {status} toward {control.path!r}"
    )

    status, refused = authorize(UNLISTED)
    assert status == 302, f"authorize with an unlisted redirect_uri answered HTTP {status}"
    reached = urllib.parse.urlsplit(browser.origin)
    assert (refused.scheme, refused.netloc) == (reached.scheme, reached.netloc), (
        f"an unlisted redirect_uri sent the browser off the hosted domain, to {refused.netloc!r}"
    )
    error = {k: v[0] for k, v in urllib.parse.parse_qs(refused.query).items()}
    assert (refused.path, error) == ("/error", {"error": "redirect_mismatch",
                                               "client_id": client_id}), (
        f"an unlisted redirect_uri redirected to {refused.path!r} with members {sorted(error)!r} "
        f"and error {error.get('error')!r}"
    )
    described = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)
    assert described["UserPoolClient"]["CallbackURLs"] == [LISTED], (
        f"the refused request changed the client's callbacks to "
        f"{described['UserPoolClient']['CallbackURLs']!r}"
    )

    idp.update_user_pool_client(**app, ClientId=client_id, CallbackURLs=[LISTED, UNLISTED])
    deadline = time.monotonic() + 120
    while True:
        status, now = authorize(UNLISTED)
        if (status, now.path) == (302, "/login") or time.monotonic() > deadline:
            break
        time.sleep(2)
    carried = urllib.parse.parse_qs(now.query).get("redirect_uri")
    assert (status, now.path, carried) == (302, "/login", [UNLISTED]), (
        f"once listed, the same redirect_uri answered HTTP {status} toward {now.path!r}"
    )


class _KeepRedirect(urllib.request.HTTPRedirectHandler):
    """Hand a 3xx back to the caller: where it points is what is asserted."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _Browser:
    """A cookie-keeping HTTPS client for one hosted domain that never follows redirects."""

    def __init__(self, origin: str, verify) -> None:
        self.origin = origin
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=_tls(verify)),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), _KeepRedirect)

    def send(self, method: str, path: str, *, form: dict | None = None):
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        req = urllib.request.Request(self.origin + path, data=data, method=method)
        if data is not None:
            req.add_header("Content-Type", "application/x-www-form-urlencoded")
        for attempt in range(10):
            try:
                with self._opener.open(req, timeout=30) as resp:
                    return resp.status, resp.headers, resp.read()
            except urllib.error.HTTPError as exc:
                return exc.code, exc.headers, exc.read()
            except urllib.error.URLError as exc:
                # A new domain's name resolves, and its addresses route, intermittently at first;
                # either way the connection never opened, so nothing was sent yet.
                reason = exc.reason
                unreachable = isinstance(reason, OSError) and reason.errno == errno.ENETUNREACH
                if not (isinstance(reason, socket.gaierror) or unreachable) or attempt == 9:
                    raise
                time.sleep(min(20.0, 2.0 * 1.5 ** attempt))


def _tls(verify) -> ssl.SSLContext:
    """The TLS context ``ctx.http_verify`` asks for: a CA bundle path, unverified, or the default."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _until_served(browser: _Browser, path: str, budget_s: float) -> str:
    """The page at ``path`` once the domain serves it 200 three reads running.

    A new domain's name and TLS answer intermittently at first, so those errors retry.
    """
    deadline = time.monotonic() + budget_s
    last, served = "no answer", 0
    while True:
        try:
            status, _, body = browser.send("GET", path)
            served = served + 1 if status == 200 else 0
            if served == 3:
                return body.decode()
            last = f"HTTP {status}"
        except (urllib.error.URLError, OSError) as exc:
            served, last = 0, type(exc).__name__
        if time.monotonic() > deadline:
            raise AssertionError(f"the hosted domain did not serve {path.split('?')[0]} within "
                                 f"{budget_s:.0f}s; last answer {last}")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the named not-found codes count as already gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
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


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

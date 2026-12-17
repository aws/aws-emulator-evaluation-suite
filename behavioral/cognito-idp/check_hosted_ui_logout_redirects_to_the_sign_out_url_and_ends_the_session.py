"""hosted-ui-logout-redirects-to-the-sign-out-url-and-ends-the-session."""
from __future__ import annotations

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

CHECK = "hosted-ui-logout-redirects-to-the-sign-out-url-and-ends-the-session"
GROUP = "hosted-ui"
SERVICES = ["cognito-idp"]

CALLBACK = "https://example.com/home"
SIGNED_OUT = "https://example.com/goodbye"
PASSWORD = "Sign-0ut-Passw0rd!"
# A new prefix domain reports ACTIVE before its host resolves and serves; this bounds that wait.
DOMAIN_READY_TIMEOUT_S = 1200.0


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GET /logout with client_id and a listed logout_uri redirects to exactly that URL and ends the
    session: before it, /oauth2/authorize returns a code at once; after it, it asks to sign in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/logout-endpoint.html"""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-hui-logout-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-hui-logout-app-"),
        AllowedOAuthFlows=["code"], AllowedOAuthScopes=["openid"],
        AllowedOAuthFlowsUserPoolClient=True, CallbackURLs=[CALLBACK], LogoutURLs=[SIGNED_OUT],
        SupportedIdentityProviders=["COGNITO"],
    )["UserPoolClient"]["ClientId"]
    prefix = ctx.unique_name("sim2real-hui-logout-")
    idp.create_user_pool_domain(Domain=prefix, UserPoolId=pool_id, ManagedLoginVersion=1)
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool_domain(Domain=prefix, UserPoolId=pool_id),
                             "ResourceNotFoundException", "InvalidParameterException"))
    username = ctx.unique_name("sim2real-hui-logout-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=PASSWORD,
                                Permanent=True)

    authorize_url = _hosted(ctx, pool_id, {"authorization_endpoint": "/oauth2/authorize"})[
        "authorization_endpoint"]
    browser = _Browser(authorize_url.removesuffix("/oauth2/authorize"), ctx.http_verify)
    query = urllib.parse.urlencode({"response_type": "code", "client_id": client_id,
                                    "redirect_uri": CALLBACK, "scope": "openid"})
    budget = min(DOMAIN_READY_TIMEOUT_S, max(60.0, (ctx.time_left() or 1500.0) - 180.0))
    page = _until_served(browser, f"/login?{query}", budget)
    status, headers, _ = browser.send(
        "POST", f"/login?{query}",
        form={"_csrf": _form_value(page, "_csrf"), "username": username, "password": PASSWORD,
              "signInSubmitButton": "Sign in"})
    assert status == 302 and (headers.get("Location") or "").startswith(f"{CALLBACK}?code="), (
        f"signing in answered HTTP {status} toward {(headers.get('Location') or '').split('?')[0]!r}"
    )

    def authorize() -> urllib.parse.SplitResult:
        status, headers, _ = browser.send("GET", f"/oauth2/authorize?{query}")
        assert status == 302, f"/oauth2/authorize answered HTTP {status}, expected a redirect"
        return urllib.parse.urlsplit(headers.get("Location") or "")

    remembered = authorize()
    assert (f"{remembered.scheme}://{remembered.netloc}{remembered.path}" == CALLBACK
            and "code" in urllib.parse.parse_qs(remembered.query)), (
        f"with a live session, authorize redirected to path {remembered.path!r}, "
        "expected the callback with a code"
    )

    status, headers, _ = browser.send("GET", "/logout?" + urllib.parse.urlencode(
        {"client_id": client_id, "logout_uri": SIGNED_OUT}))
    assert (status, headers.get("Location")) == (302, SIGNED_OUT), (
        f"/logout answered HTTP {status} toward {headers.get('Location')!r}, "
        f"expected exactly {SIGNED_OUT!r}"
    )

    forgotten = authorize()
    assert forgotten.path == "/login" and "code" not in urllib.parse.parse_qs(forgotten.query), (
        f"after /logout, authorize redirected to path {forgotten.path!r}, expected /login"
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
                # A new domain's name resolves intermittently at first; nothing was sent yet.
                if not isinstance(exc.reason, socket.gaierror) or attempt == 9:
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


def _form_value(page: str, name: str) -> str:
    """The value of the hidden form input ``name`` on a login page."""
    marker = f'name="{name}" value="'
    start = page.find(marker)
    assert start >= 0, f"the login page carried no {name!r} input"
    start += len(marker)
    return page[start:page.index('"', start)]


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

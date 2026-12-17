"""hosted-ui-authorize-redirects-to-its-login-page-with-the-request-parameters."""
from __future__ import annotations

import html
import http.cookiejar
import json
import re
import secrets
import socket
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "hosted-ui-authorize-redirects-to-its-login-page-with-the-request-parameters"
GROUP = "hosted-ui"
SERVICES = ["cognito-idp"]

CALLBACK = "https://example.com/after-authorize"
# A new prefix domain reports ACTIVE before its host resolves and serves; this bounds that wait.
DOMAIN_READY_TIMEOUT_S = 1200.0


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """GET /oauth2/authorize with no identity provider redirects to /login on the same domain with
    the request's own parameters, and that page is a sign-in form posting back this client's
    client_id, redirect_uri and state.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authorization-endpoint.html"""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-hui-authz-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-hui-authz-app-"),
        AllowedOAuthFlows=["code"], AllowedOAuthScopes=["openid", "profile"],
        AllowedOAuthFlowsUserPoolClient=True, CallbackURLs=[CALLBACK],
        SupportedIdentityProviders=["COGNITO"],
    )["UserPoolClient"]["ClientId"]
    prefix = ctx.unique_name("sim2real-hui-authz-")
    idp.create_user_pool_domain(Domain=prefix, UserPoolId=pool_id, ManagedLoginVersion=1)
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool_domain(Domain=prefix, UserPoolId=pool_id),
                             "ResourceNotFoundException", "InvalidParameterException"))

    authorize = _hosted(ctx, pool_id, {"authorization_endpoint": "/oauth2/authorize"})[
        "authorization_endpoint"]
    origin = authorize.removesuffix("/oauth2/authorize")
    browser = _Browser(origin, ctx.http_verify)
    budget = min(DOMAIN_READY_TIMEOUT_S, max(60.0, (ctx.time_left() or 1500.0) - 180.0))
    warm = urllib.parse.urlencode({"response_type": "code", "client_id": client_id,
                                   "redirect_uri": CALLBACK})
    _until_served(browser, f"/login?{warm}", budget)

    sent = {"response_type": "code", "client_id": client_id, "redirect_uri": CALLBACK,
            "scope": "openid profile", "state": secrets.token_hex(10)}
    status, headers, body = browser.send(
        "GET", "/oauth2/authorize?" + urllib.parse.urlencode(sent))
    location = headers.get("Location") or ""
    target = urllib.parse.urlsplit(location)
    assert status == 302, f"/oauth2/authorize answered HTTP {status} {body[:160]!r}, expected 302"
    reached = urllib.parse.urlsplit(browser.origin)
    assert (target.scheme, target.netloc, target.path) == (reached.scheme, reached.netloc,
                                                            "/login"), (
        f"/oauth2/authorize redirected to path {target.path!r} on the host it was sent to "
        f"{target.netloc == reached.netloc!r}, expected /login there"
    )
    carried = {k: v[0] for k, v in urllib.parse.parse_qs(target.query).items()}
    assert carried == sent, (
        f"the /login redirect carried {sorted(carried)!r}; equal per sent parameter: "
        f"{ {k: carried.get(k) == v for k, v in sent.items()}!r}"
    )

    status, headers, body = browser.send("GET", f"{target.path}?{target.query}")
    page = body.decode()
    assert status == 200 and headers.get_content_type() == "text/html", (
        f"the login page answered HTTP {status} as {headers.get_content_type()!r}"
    )
    _form_value(page, "_csrf")
    assert 'name="username"' in page and 'name="password"' in page, (
        "the login page carried no username and password inputs"
    )
    echoed = [_action_query(a) for a in re.findall(r'<form[^>]*\saction="([^"]*)"', page)]
    wanted = {k: sent[k] for k in ("client_id", "redirect_uri", "state")}
    assert any({k: q.get(k) for k in wanted} == wanted for q in echoed), (
        f"no sign-in form posts back this client's request: {len(echoed)} form actions, members "
        f"{[sorted(q) for q in echoed]!r}"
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


def _action_query(action: str) -> dict:
    """The query parameters of a form's ``action`` attribute, HTML entities decoded."""
    query = urllib.parse.urlsplit(html.unescape(action)).query
    return {k: v[0] for k, v in urllib.parse.parse_qs(query).items()}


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

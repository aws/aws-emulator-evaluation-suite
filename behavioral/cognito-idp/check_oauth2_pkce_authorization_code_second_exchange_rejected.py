"""oauth2-pkce-authorization-code-second-exchange-rejected."""
from __future__ import annotations

import base64
import hashlib
import http.cookiejar
import json
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from email.message import Message

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oauth2-pkce-authorization-code-second-exchange-rejected"
GROUP = "oauth2-authorization-code"
SERVICES = ["cognito-idp"]

# A new prefix domain is ACTIVE at once but its hostname can take several minutes to serve.
DOMAIN_READY_TIMEOUT_S = 1200.0
PASSWORD = "Example-Passw0rd-3k!"
REDIRECT = "https://example.com/cb"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An authorization code issued to a PKCE S256 sign-in exchanges once at /oauth2/token for ID,
    access and refresh tokens; presenting the same code and verifier again is refused with
    invalid_grant and issues nothing, while the tokens from the first exchange keep working."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-pkce-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-pkce-app-"),
        ExplicitAuthFlows=["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        AllowedOAuthFlowsUserPoolClient=True, AllowedOAuthFlows=["code"],
        AllowedOAuthScopes=["openid", "aws.cognito.signin.user.admin"],
        CallbackURLs=[REDIRECT], SupportedIdentityProviders=["COGNITO"],
    )["UserPoolClient"]["ClientId"]

    prefix = ctx.unique_name("sim2real-pkce-")
    idp.create_user_pool_domain(UserPoolId=pool_id, Domain=prefix)
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool_domain(UserPoolId=pool_id, Domain=prefix),
                             "ResourceNotFoundException", "InvalidParameterException"))
    authorize_url = _hosted(ctx, pool_id, {"authorization_endpoint": "/oauth2/authorize"})[
        "authorization_endpoint"]
    browser = _Browser(authorize_url.removesuffix("/oauth2/authorize"), ctx.http_verify)

    user = ctx.unique_name("sim2real-pkce-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
                             "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=PASSWORD, Permanent=True)

    # RFC 7636: a 64-character verifier and its S256 challenge.
    verifier = hashlib.sha256(prefix.encode()).hexdigest()
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    query = urllib.parse.urlencode({
        "response_type": "code", "client_id": client_id, "redirect_uri": REDIRECT,
        "scope": "openid aws.cognito.signin.user.admin",
        "code_challenge": challenge, "code_challenge_method": "S256",
    })

    # The authorize endpoint sends the browser to the sign-in page; polling it waits for the host.
    status, headers, _ = _until_served(ctx, lambda: browser.go("GET", f"/oauth2/authorize?{query}"),
                                       want_status=302)
    login_path = urllib.parse.urlsplit(headers.get("Location", ""))
    assert login_path.path == "/login", f"/oauth2/authorize redirected to path {login_path.path!r}"
    status, _, page = browser.go("GET", f"/login?{login_path.query}")
    form_token = re.search(rb'name="_csrf"\s+value="([^"]+)"', page)
    assert status == 200 and form_token, f"the sign-in page answered HTTP {status!r} without a _csrf field"
    status, headers, _ = browser.go("POST", f"/login?{login_path.query}", form={
        "_csrf": form_token.group(1).decode(), "username": user, "password": PASSWORD,
        "signInSubmitButton": "Sign in"})
    landing = urllib.parse.urlsplit(headers.get("Location", ""))
    issued = urllib.parse.parse_qs(landing.query).get("code", [])
    assert status == 302 and f"{landing.scheme}://{landing.netloc}{landing.path}" == REDIRECT and issued, (
        f"signing in answered HTTP {status!r} to {landing.scheme}://{landing.netloc}{landing.path} "
        f"with {len(issued)} code(s)"
    )

    exchange = {"grant_type": "authorization_code", "client_id": client_id, "code": issued[0],
                "redirect_uri": REDIRECT, "code_verifier": verifier}
    status, _, raw = browser.go("POST", "/oauth2/token", form=exchange)
    tokens = _doc(raw)
    assert status == 200, f"the first code exchange returned HTTP {status!r} {raw[:200]!r}"
    assert sorted(tokens) == ["access_token", "expires_in", "id_token", "refresh_token", "token_type"], (
        f"the first code exchange returned members {sorted(tokens)!r}"
    )

    status, _, raw = browser.go("POST", "/oauth2/token", form=exchange)
    assert (status, _doc(raw)) == (400, {"error": "invalid_grant"}), (
        f"exchanging the same code a second time returned HTTP {status!r} {raw[:200]!r}, "
        "expected 400 invalid_grant and no tokens"
    )

    # The refused replay revokes nothing the first exchange issued.
    assert idp.get_user(AccessToken=tokens["access_token"])["Username"] == user, (
        "GetUser refused the access token from the first code exchange"
    )
    status, _, raw = browser.go("POST", "/oauth2/token", form={
        "grant_type": "refresh_token", "client_id": client_id, "refresh_token": tokens["refresh_token"]})
    assert status == 200 and "access_token" in _doc(raw), (
        f"the first exchange's refresh token returned HTTP {status!r} {raw[:200]!r}"
    )


class _KeepRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # a 302 is the answer; the callback is never fetched
        return None


class _Browser:
    """Requests to one origin sharing a cookie jar, with redirects returned rather than followed."""

    def __init__(self, origin: str, verify) -> None:
        self.origin = origin
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=_tls(verify)),
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), _KeepRedirects())

    def go(self, method: str, path: str, *, form: dict | None = None) -> tuple[int, Message, bytes]:
        data = urllib.parse.urlencode(form).encode() if form is not None else None
        headers = {"Content-Type": "application/x-www-form-urlencoded"} if form is not None else {}
        req = urllib.request.Request(self.origin + path, data=data, method=method,
                                     headers=headers)
        try:
            with self.opener.open(req, timeout=30) as resp:
                return resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as err:
            return err.code, err.headers, err.read()


def _until_served(ctx, send, *, want_status: int):
    """Repeat ``send`` with backoff until it answers ``want_status``; raise when the wait runs out."""
    left = ctx.time_left()
    budget = DOMAIN_READY_TIMEOUT_S if left is None else min(DOMAIN_READY_TIMEOUT_S, left - 120)
    deadline, pause, seen = time.monotonic() + budget, 2.0, None
    while True:
        try:
            answer = send()
            if answer[0] == want_status:
                return answer
            seen = (answer[0], answer[-1][:80])
        except (urllib.error.URLError, OSError) as exc:
            seen = type(exc).__name__
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"the prefix domain never answered HTTP {want_status} within "
                                 f"{budget:.0f}s; last answer {seen!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _doc(raw: bytes) -> dict:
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

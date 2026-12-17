"""oauth2-token-revoked-refresh-token-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oauth2-token-revoked-refresh-token-rejected"
GROUP = "oauth2-revocation"
SERVICES = ["cognito-idp"]

# A new prefix domain is ACTIVE at once but its hostname can take several minutes to serve.
DOMAIN_READY_TIMEOUT_S = 1200.0
PASSWORD = "Example-Passw0rd-7q!"


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """After /oauth2/revoke accepts a refresh token, /oauth2/token refuses a refresh grant with it as
    invalid_grant and its access tokens stop working, while another session of the same user and app
    client keeps refreshing; revoking the same token again still answers 200 with no body."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-revoke-pool-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-revoke-app-"),
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    prefix = ctx.unique_name("sim2real-revoke-")
    idp.create_user_pool_domain(UserPoolId=pool_id, Domain=prefix)
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool_domain(UserPoolId=pool_id, Domain=prefix),
                             "ResourceNotFoundException", "InvalidParameterException"))
    hosted = _hosted(ctx, pool_id, {"token_endpoint": "/oauth2/token",
                                    "revocation_endpoint": "/oauth2/revoke"})
    token_url, revoke_url = hosted["token_endpoint"], hosted["revocation_endpoint"]
    tls = _tls(ctx.http_verify)

    user = ctx.unique_name("sim2real-revoke-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    ctx.on_cleanup(_teardown(lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user),
                             "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=PASSWORD, Permanent=True)

    def sign_in() -> str:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": PASSWORD},
        )["AuthenticationResult"]["RefreshToken"]

    doomed, kept = sign_in(), sign_in()

    def refresh(token: str) -> tuple[int, bytes]:
        return _form(tls, token_url,
                     {"grant_type": "refresh_token", "client_id": client_id, "refresh_token": token})

    # Positive control before the revoke, which also waits until the new hostname serves.
    status, raw = _until_served(ctx, lambda: refresh(doomed), want_status=200)
    doomed_access = _doc(raw)["access_token"]
    assert idp.get_user(AccessToken=doomed_access)["Username"] == user, (
        "GetUser refused the access token the refresh grant minted before any revoke"
    )

    revoke = {"token": doomed, "client_id": client_id}
    status, raw = _form(tls, revoke_url, revoke)
    assert (status, raw) == (200, b""), f"revoking the refresh token returned HTTP {status!r} {raw[:200]!r}"

    status, raw = refresh(doomed)
    assert (status, _doc(raw)) == (400, {"error": "invalid_grant"}), (
        f"a refresh grant with the revoked token returned HTTP {status!r} {raw[:200]!r}, "
        "expected 400 invalid_grant and no tokens"
    )
    code, message = _refusal(lambda: idp.get_user(AccessToken=doomed_access))
    assert (code, message) == ("NotAuthorizedException", "Access Token has been revoked"), (
        f"GetUser with an access token of the revoked session answered {code!r}: {message!r}"
    )

    # The revoke is scoped to its own session: the other one still refreshes and works.
    status, raw = refresh(kept)
    assert status == 200, f"the unrevoked session's refresh grant returned HTTP {status!r} {raw[:200]!r}"
    assert idp.get_user(AccessToken=_doc(raw)["access_token"])["Username"] == user, (
        "GetUser refused the unrevoked session's fresh access token"
    )

    status, raw = _form(tls, revoke_url, revoke)
    assert (status, raw) == (200, b""), (
        f"revoking an already revoked token returned HTTP {status!r} {raw[:200]!r}, expected 200 empty"
    )


def _form(tls, url: str, fields: dict) -> tuple[int, bytes]:
    """POST url-encoded ``fields``; returns the status and the raw body."""
    req = urllib.request.Request(url, data=urllib.parse.urlencode(fields).encode(),
                                 method="POST",
                                 headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=30, context=tls) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, err.read()


def _until_served(ctx, send, *, want_status: int) -> tuple[int, bytes]:
    """Repeat ``send`` with backoff until it answers ``want_status``; raise when the wait runs out."""
    left = ctx.time_left()
    budget = DOMAIN_READY_TIMEOUT_S if left is None else min(DOMAIN_READY_TIMEOUT_S, left - 120)
    deadline, pause, seen = time.monotonic() + budget, 2.0, None
    while True:
        try:
            status, raw = send()
            if status == want_status:
                return status, raw
            seen = (status, raw[:80])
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


def _refusal(call) -> tuple[str, str]:
    """The (code, message) ``call`` is refused with; a call that succeeds raises."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call was expected to be refused but succeeded")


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

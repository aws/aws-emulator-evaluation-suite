"""username-of-128-characters-signs-in-and-129-rejected."""
from __future__ import annotations

import base64
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "username-of-128-characters-signs-in-and-129-rejected"
GROUP = "limits"
SERVICES = ["cognito-idp"]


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _claims(jwt: str) -> dict:
    seg = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))


def _named(idp, pool_id: str, username: str) -> list[str]:
    """Usernames ListUsers returns for an exact username filter, across every page."""
    found: list[str] = []
    pages = idp.get_paginator("list_users").paginate(
        UserPoolId=pool_id, Filter=f'username = "{username}"')
    for page in pages:
        found.extend(u["Username"] for u in page["Users"])
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """A username of exactly 128 characters is created, signs in and is the token's username;
    a 129-character username is refused and no such user appears in the pool.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-unlen-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-unlen-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    stem = ctx.unique_name("sim2real-u")
    at_limit = (stem + "-" + "n" * 128)[:128]
    over = at_limit + "n"
    assert len(at_limit) == 128 and len(over) == 129, "username lengths were built wrong"

    created = idp.admin_create_user(UserPoolId=pool_id, Username=at_limit,
                                    MessageAction="SUPPRESS")["User"]
    assert created["Username"] == at_limit, (
        f"AdminCreateUser stored a {len(created['Username'])}-character username, not 128"
    )
    password = "Lim1t-Pass!word"
    idp.admin_set_user_password(UserPoolId=pool_id, Username=at_limit, Password=password,
                                Permanent=True)
    auth = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": at_limit, "PASSWORD": password},
    ).get("AuthenticationResult") or {}
    assert "AccessToken" in auth, f"the 128-character username did not sign in: {auth!r}"
    token_name = _claims(auth["AccessToken"]).get("username")
    assert token_name == at_limit, (
        f"access token username claim has {len(token_name or '')} characters, expected 128"
    )

    code, msg = _refusal(lambda: idp.admin_create_user(
        UserPoolId=pool_id, Username=over, MessageAction="SUPPRESS"))
    assert (code, msg) == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'username' failed to satisfy constraint: "
        "Member must have length less than or equal to 128",
    ), f"a 129-character username gave {(code, msg)!r}"

    # The 128-character user is listed; the refused 129-character one never is.
    deadline = time.monotonic() + 60
    while at_limit not in _named(idp, pool_id, at_limit):
        assert time.monotonic() < deadline, "the 128-character user never appeared in ListUsers"
        time.sleep(2)
    assert _named(idp, pool_id, over) == [], "a user with the refused 129-character name exists"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

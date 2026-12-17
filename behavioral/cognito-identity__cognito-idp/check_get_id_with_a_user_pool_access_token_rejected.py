"""get-id-with-a-user-pool-access-token-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-id-with-a-user-pool-access-token-rejected"
GROUP = "login-tokens"
SERVICES = ["cognito-identity", "cognito-idp"]

_PASS = "Token-Kind-Check-62!"
_HEX_GUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _matches(value, pattern, name):
    """Fail unless ``value`` is a string fully matching the documented ``pattern``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{name} is not of the documented shape {pattern!r}"
    )


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _code_and_message(fn):
    """The refusal ``fn`` raises as ``(code, message)``; it raises itself when ``fn`` succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _listed(cid, identity_pool):
    out, nxt = set(), None
    while True:
        extra = {"NextToken": nxt} if nxt else {}
        page = cid.list_identities(IdentityPoolId=identity_pool, MaxResults=60, **extra)
        out.update(i["IdentityId"] for i in page["Identities"])
        nxt = page.get("NextToken")
        if not nxt:
            return out


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetId refuses a genuine, unexpired user pool access token in Logins (NotAuthorizedException)
    and creates no identity, while the ID token from the same sign-in finds one.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/getting-started-identity-pools-application.html
    """
    idp = ctx.client("cognito-idp")
    cid = ctx.client("cognito-identity")

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-tok-"), UserPoolTags={"sim2real": CHECK}
    )["UserPool"]["Id"]
    _matches(pool_id, rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", "the user pool id")
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-mobile", GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    _matches(app, r"[\w+]{1,128}", "the app client id")
    login_key = f"cognito-idp.{ctx.region}.amazonaws.com/{pool_id}"

    identity_pool = cid.create_identity_pool(
        IdentityPoolName=ctx.unique_name("sim2real_xsvc_tok_").replace("-", "_"),
        AllowUnauthenticatedIdentities=False,
        CognitoIdentityProviders=[{"ProviderName": login_key, "ClientId": app}],
        IdentityPoolTags={"sim2real": CHECK},
    )["IdentityPoolId"]
    _matches(identity_pool, rf"{re.escape(ctx.region)}:{_HEX_GUID}", "the identity pool id")
    ctx.on_cleanup(_teardown(lambda: cid.delete_identity_pool(IdentityPoolId=identity_pool),
                             "ResourceNotFoundException"))

    user = ctx.unique_name("member-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS", TemporaryPassword=_PASS
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_PASS, Permanent=True)
    tokens = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _PASS},
    )["AuthenticationResult"]
    # The access token is valid for the user pool itself: GetUser accepts it.
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == user, "the access token does not authenticate its own user"

    got = _code_and_message(lambda: cid.get_id(
        IdentityPoolId=identity_pool, Logins={login_key: tokens["AccessToken"]}
    ))
    assert got == (
        "NotAuthorizedException",
        "Invalid login token. Missing a required claim: aud",
    ), f"GetId with an access token answered {got!r}"
    before = _listed(cid, identity_pool)
    assert before == set(), (
        f"the refused GetId left {len(before)} identities in the pool; expected none"
    )

    found = cid.get_id(IdentityPoolId=identity_pool, Logins={login_key: tokens["IdToken"]})
    identity_id = found["IdentityId"]
    _matches(identity_id, rf"{re.escape(ctx.region)}:{_HEX_GUID}", "the IdentityId GetId returned")
    after = _listed(cid, identity_pool)
    assert after == {identity_id}, (
        f"after the ID token's GetId the pool lists {len(after)} identities, expected exactly one"
    )
    logins = cid.describe_identity(IdentityId=identity_id).get("Logins")
    assert logins == [login_key], f"the identity lists logins {logins!r}, expected [{login_key!r}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

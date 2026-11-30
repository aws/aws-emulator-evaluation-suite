"""change-password-trailing-tab-rejected-inner-tab-accepted."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-password-trailing-tab-rejected-inner-tab-accepted"
GROUP = "password-grammar"
SERVICES = ["cognito-idp"]

FIRST_SECRET = "Bq6!Lh3Tn9vX"
TAB_AT_END = "Wd5&Qm8z\t"
TAB_INSIDE = "Wd5&Qm\t8z"
PATTERN_REFUSAL = (
    "1 validation error detected: Value at 'proposedPassword' failed to satisfy "
    "constraint: Member must satisfy regular expression pattern: ^[\\S]+.*[\\S]+$"
)
WRONG_SECRET = ("NotAuthorizedException", "Incorrect username or password.")
CLIENT_ID_FORM = re.compile(r"[\w+]{1,128}")


def _refusal(call) -> tuple[str, str]:
    """(code, message) the call is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {answer!r}")


def _drop(remove, *gone: str):
    """Cleanup calling ``remove``; only the named not-found codes are swallowed."""

    def undo() -> None:
        try:
            remove()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """ChangePassword refuses a proposed password ending in a tab, leaving the old one in force,
    and accepts the same characters with the tab inside, which then signs in in its place.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-tabpw-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop(lambda p=pool_id: idp.delete_user_pool(UserPoolId=p),
                         "ResourceNotFoundException"))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"the new pool id is not <region>_<suffix>: length {len(pool_id)}"
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sim2real-tabpw-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_drop(
        lambda p=pool_id, c=client_id: idp.delete_user_pool_client(UserPoolId=p, ClientId=c),
        "ResourceNotFoundException"))
    assert CLIENT_ID_FORM.fullmatch(client_id), (
        f"the new app client id does not match [\\w+]{{1,128}}: length {len(client_id)}"
    )

    username = "richard.roe"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    ctx.on_cleanup(_drop(lambda p=pool_id, u=username: idp.admin_delete_user(UserPoolId=p, Username=u),
                         "UserNotFoundException", "ResourceNotFoundException"))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=FIRST_SECRET,
                                Permanent=True)

    def sign_in(secret: str) -> dict:
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": secret},
        )

    token = sign_in(FIRST_SECRET)["AuthenticationResult"]["AccessToken"]

    refused = _refusal(lambda: idp.change_password(
        PreviousPassword=FIRST_SECRET, ProposedPassword=TAB_AT_END, AccessToken=token))
    assert refused == ("InvalidParameterException", PATTERN_REFUSAL), (
        f"a proposed password ending in a tab was answered with {refused!r}"
    )
    after_refusal = sign_in(FIRST_SECRET)
    assert after_refusal["AuthenticationResult"]["AccessToken"], (
        f"the current password stopped signing in after the refusal: {sorted(after_refusal)!r}"
    )
    not_stored = _refusal(lambda: sign_in(TAB_AT_END))
    assert not_stored == WRONG_SECRET, (
        f"signing in with the refused password was answered with {not_stored!r}"
    )

    idp.change_password(PreviousPassword=FIRST_SECRET, ProposedPassword=TAB_INSIDE,
                        AccessToken=token)
    rotated = sign_in(TAB_INSIDE)
    assert rotated["AuthenticationResult"]["AccessToken"], (
        f"the accepted password with an inner tab does not sign in: {sorted(rotated)!r}"
    )
    retired = _refusal(lambda: sign_in(FIRST_SECRET))
    assert retired == WRONG_SECRET, f"the replaced password was answered with {retired!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

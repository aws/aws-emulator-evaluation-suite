"""change-password-with-token-of-deleted-user-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-password-with-token-of-deleted-user-rejected"
GROUP = "user-self-service"
SERVICES = ["cognito-idp"]

_GONE = ("UserNotFoundException", "User does not exist.")
_BAD_LOGIN = ("NotAuthorizedException", "Incorrect username or password.")


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _drop_pool(idp, pool_id: str) -> None:
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _sign_in(idp, pool_id: str, client_id: str, username: str, password: str) -> str:
    """The access token an admin password sign-in returns for ``username``."""
    out = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )
    return out["AuthenticationResult"]["AccessToken"]


def _provision_user(idp, pool_id: str, username: str, password: str) -> None:
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True,
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An access token issued before its user was deleted cannot change a password: ChangePassword
    answers UserNotFoundException, and a user recreated under the same name keeps its own password.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_ChangePassword.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-cpw-gone-"),
        UserPoolTags={"sim2real": "change-password-deleted-user"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _drop_pool(idp, pid))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="self-service",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = f"member-{uuid.uuid4().hex[:10]}"
    first = f"Aa1!{uuid.uuid4().hex[:12]}"
    second = f"Bb2#{uuid.uuid4().hex[:12]}"
    third = f"Cc3%{uuid.uuid4().hex[:12]}"
    _provision_user(idp, pool_id, username, first)
    token = _sign_in(idp, pool_id, client_id, username, first)

    # Positive control: the live token changes the password, and only the new one signs in.
    idp.change_password(PreviousPassword=first, ProposedPassword=second, AccessToken=token)
    _sign_in(idp, pool_id, client_id, username, second)
    stale = _refusal(lambda: _sign_in(idp, pool_id, client_id, username, first))
    assert stale == _BAD_LOGIN, f"the replaced password still answered {stale!r}, expected {_BAD_LOGIN!r}"

    idp.admin_delete_user(UserPoolId=pool_id, Username=username)
    got = _refusal(lambda: idp.change_password(
        PreviousPassword=second, ProposedPassword=third, AccessToken=token,
    ))
    assert got == _GONE, f"ChangePassword with the deleted user's token answered {got!r}, expected {_GONE!r}"
    absent = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=username))
    assert absent == _GONE, f"AdminGetUser after the delete answered {absent!r}, expected {_GONE!r}"

    # A new user under the same name keeps its own password: the refused change wrote nothing.
    _provision_user(idp, pool_id, username, second)
    fresh = _sign_in(idp, pool_id, client_id, username, second)
    unchanged = _refusal(lambda: _sign_in(idp, pool_id, client_id, username, third))
    assert unchanged == _BAD_LOGIN, (
        f"the password the refused call proposed answered {unchanged!r}, expected {_BAD_LOGIN!r}"
    )
    idp.change_password(PreviousPassword=second, ProposedPassword=third, AccessToken=fresh)
    _sign_in(idp, pool_id, client_id, username, third)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

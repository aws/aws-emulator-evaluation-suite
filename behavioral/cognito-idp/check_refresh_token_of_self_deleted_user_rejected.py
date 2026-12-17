"""refresh-token-of-self-deleted-user-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refresh-token-of-self-deleted-user-rejected"
GROUP = "self-service-delete"
SERVICES = ["cognito-idp"]

_GONE = ("NotAuthorizedException", "The user has been deleted for the associated refresh token")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The ``(code, message)`` that ``fn`` is refused with; a success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """After a user deletes their own profile, their refresh token issues no new tokens, while
    a second user's refresh token in the same app client keeps issuing them.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_DeleteUser.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/amazon-cognito-user-pools-using-the-refresh-token.html
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-refreshdel-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool),
                             "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName="refresh-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    sessions = {}
    for role in ("leaver", "stayer"):
        name = f"{role}-{secrets.token_hex(5)}"
        password = "Rq3&" + secrets.token_hex(10)
        idp.admin_create_user(UserPoolId=pool, Username=name, MessageAction="SUPPRESS")
        idp.admin_set_user_password(UserPoolId=pool, Username=name, Password=password,
                                    Permanent=True)
        result = idp.initiate_auth(
            ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": password},
        )["AuthenticationResult"]
        sessions[role] = (name, result["AccessToken"], result["RefreshToken"])

    def refresh(token):
        return idp.initiate_auth(ClientId=app, AuthFlow="REFRESH_TOKEN_AUTH",
                                 AuthParameters={"REFRESH_TOKEN": token})

    leaver, leaver_access, leaver_refresh = sessions["leaver"]
    renewed = refresh(leaver_refresh)["AuthenticationResult"]["AccessToken"]
    assert idp.get_user(AccessToken=renewed)["Username"] == leaver, (
        "the leaver's refreshed access token does not read the leaver")

    idp.delete_user(AccessToken=leaver_access)

    got = _refused(lambda: refresh(leaver_refresh))
    assert got == _GONE, f"refreshing the self-deleted user's session answered {got!r}"
    absent = _refused(lambda: idp.admin_get_user(UserPoolId=pool, Username=leaver))
    assert absent == ("UserNotFoundException", "User does not exist."), (
        f"reading the self-deleted user answered {absent!r}")

    stayer, _, stayer_refresh = sessions["stayer"]
    kept = refresh(stayer_refresh)["AuthenticationResult"]["AccessToken"]
    reader = idp.get_user(AccessToken=kept)["Username"]
    assert reader == stayer, f"the other user's refreshed token reads {reader!r}, not {stayer!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

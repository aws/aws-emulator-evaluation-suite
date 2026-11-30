"""update-user-attributes-with-token-of-deleted-user-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-user-attributes-with-token-of-deleted-user-rejected"
GROUP = "user-self-service"
SERVICES = ["cognito-idp"]

_NO_USER = ("UserNotFoundException", "User does not exist.")


def _failure(fn) -> tuple:
    """The (code, message) pair ``fn`` is refused with; a call that succeeds raises."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {reply!r}")


def _delete_pool(idp, pool_id: str) -> None:
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _attribute(idp, pool_id: str, username: str, name: str):
    attrs = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]
    return {a["Name"]: a["Value"] for a in attrs}.get(name)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """UpdateUserAttributes refuses the access token of a deleted user with UserNotFoundException,
    and the attribute it carried never lands on a user later created under that username.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_UpdateUserAttributes.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-attr-gone-"),
        UserPoolTags={"sim2real": "update-attributes-deleted-user"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _delete_pool(idp, pid))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="profile-editor",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    login = f"profile-{uuid.uuid4().hex[:10]}"
    secret = f"Xy9&{uuid.uuid4().hex[:14]}"

    def enrol() -> str:
        idp.admin_create_user(
            UserPoolId=pool_id, Username=login, MessageAction="SUPPRESS",
            UserAttributes=[{"Name": "name", "Value": "Jane Doe"}],
        )
        idp.admin_set_user_password(UserPoolId=pool_id, Username=login, Password=secret,
                                    Permanent=True)
        result = idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": login, "PASSWORD": secret},
        )["AuthenticationResult"]
        return result["AccessToken"]

    token = enrol()
    idp.update_user_attributes(AccessToken=token,
                               UserAttributes=[{"Name": "name", "Value": "Mary Major"}])
    edited = _attribute(idp, pool_id, login, "name")
    assert edited == "Mary Major", f"the live token's edit left name {edited!r}, expected 'Mary Major'"

    idp.admin_delete_user(UserPoolId=pool_id, Username=login)
    answer = _failure(lambda: idp.update_user_attributes(
        AccessToken=token, UserAttributes=[{"Name": "name", "Value": "Richard Roe"}],
    ))
    assert answer == _NO_USER, (
        f"UpdateUserAttributes with the deleted user's token answered {answer!r}, expected {_NO_USER!r}"
    )
    lookup = _failure(lambda: idp.admin_get_user(UserPoolId=pool_id, Username=login))
    assert lookup == _NO_USER, f"AdminGetUser after the delete answered {lookup!r}, expected {_NO_USER!r}"

    second_token = enrol()
    kept = _attribute(idp, pool_id, login, "name")
    assert kept == "Jane Doe", (
        f"the recreated user carries name {kept!r}, expected its own 'Jane Doe' and not the refused edit"
    )
    idp.update_user_attributes(AccessToken=second_token,
                               UserAttributes=[{"Name": "name", "Value": "Richard Roe"}])
    final = _attribute(idp, pool_id, login, "name")
    assert final == "Richard Roe", f"the new user's own token left name {final!r}, expected 'Richard Roe'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

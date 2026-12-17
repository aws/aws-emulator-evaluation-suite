"""delete-user-old-token-on-unconfirmed-namesake-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-user-old-token-on-unconfirmed-namesake-rejected"
GROUP = "self-service-delete"
SERVICES = ["cognito-idp"]

_NOT_CONFIRMED = ("UserNotConfirmedException", "User is not confirmed.")
_NO_USER = ("UserNotFoundException", "User does not exist.")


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


def _password() -> str:
    return "Kv8%" + secrets.token_hex(10)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DeleteUser with a token whose username now belongs to an unconfirmed sign-up is refused as
    unconfirmed and deletes nothing; once that user is confirmed its own token deletes the profile.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_DeleteUser.html
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-deluser-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool),
                             "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName="self-delete-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_ADMIN_USER_PASSWORD_AUTH",
                           "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    name = "holder-" + secrets.token_hex(5)
    original = _password()
    idp.admin_create_user(UserPoolId=pool, Username=name, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool, Username=name, Password=original,
                                Permanent=True)
    old_token = idp.admin_initiate_auth(
        UserPoolId=pool, ClientId=app, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": name, "PASSWORD": original},
    )["AuthenticationResult"]["AccessToken"]
    me = idp.get_user(AccessToken=old_token)
    assert me["Username"] == name, f"the first account's token reads user {me['Username']!r}"
    first_sub = {a["Name"]: a["Value"] for a in me["UserAttributes"]}["sub"]

    idp.admin_delete_user(UserPoolId=pool, Username=name)
    replacement = _password()
    signed_up = idp.sign_up(ClientId=app, Username=name, Password=replacement)
    assert signed_up["UserConfirmed"] is False, (
        f"the new sign-up reports UserConfirmed={signed_up['UserConfirmed']!r}")
    assert signed_up["UserSub"] != first_sub, "the new sign-up reused the deleted account's sub"

    got = _refused(lambda: idp.delete_user(AccessToken=old_token))
    assert got == _NOT_CONFIRMED, f"DeleteUser with the earlier token answered {got!r}"

    kept = idp.admin_get_user(UserPoolId=pool, Username=name)
    assert kept["UserStatus"] == "UNCONFIRMED", (
        f"after the refused delete the user is {kept['UserStatus']!r}, expected UNCONFIRMED")
    kept_sub = {a["Name"]: a["Value"] for a in kept["UserAttributes"]}["sub"]
    assert kept_sub == signed_up["UserSub"], "the refused delete left a different user in place"

    idp.admin_confirm_sign_up(UserPoolId=pool, Username=name)
    own_token = idp.initiate_auth(
        ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": name, "PASSWORD": replacement},
    )["AuthenticationResult"]["AccessToken"]
    idp.delete_user(AccessToken=own_token)

    gone = _refused(lambda: idp.admin_get_user(UserPoolId=pool, Username=name))
    assert gone == _NO_USER, f"reading the self-deleted user answered {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

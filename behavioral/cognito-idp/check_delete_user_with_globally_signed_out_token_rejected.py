"""delete-user-with-globally-signed-out-token-rejected."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-user-with-globally-signed-out-token-rejected"
GROUP = "self-service-delete"
SERVICES = ["cognito-idp"]

_REVOKED = ("NotAuthorizedException", "Access Token has been revoked")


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


def _accepted_token(idp, sign_in) -> str:
    """A token from a new sign-in that GetUser accepts.

    A token issued within the same second as the sign-out can still read as revoked.
    """
    last = None
    for _ in range(10):
        token = sign_in()
        try:
            idp.get_user(AccessToken=token)
            return token
        except ClientError as exc:
            last = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if last != _REVOKED:
                raise
        time.sleep(1)
    raise AssertionError(f"every sign-in after the sign-out issued a revoked token: {last!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """DeleteUser with an access token that GlobalSignOut revoked is refused and the profile stays;
    a token from a sign-in after the sign-out deletes it.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_GlobalSignOut.html
    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_DeleteUser.html
    """
    idp = ctx.client("cognito-idp")
    pool = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-signoutdel-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool),
                             "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool,
        ClientName="signout-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    name = "owner-" + secrets.token_hex(5)
    password = "Mz6^" + secrets.token_hex(10)
    idp.admin_create_user(UserPoolId=pool, Username=name, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool, Username=name, Password=password,
                                Permanent=True)

    def sign_in():
        return idp.initiate_auth(
            ClientId=app, AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": password},
        )["AuthenticationResult"]["AccessToken"]

    revoked = sign_in()
    assert idp.get_user(AccessToken=revoked)["Username"] == name, (
        "the first access token does not read its own user")
    idp.global_sign_out(AccessToken=revoked)

    got = _refused(lambda: idp.delete_user(AccessToken=revoked))
    assert got == _REVOKED, f"DeleteUser with the signed-out token answered {got!r}"
    status = idp.admin_get_user(UserPoolId=pool, Username=name)["UserStatus"]
    assert status == "CONFIRMED", f"after the refused delete the user is {status!r}"

    fresh = _accepted_token(idp, sign_in)
    idp.delete_user(AccessToken=fresh)
    gone = _refused(lambda: idp.admin_get_user(UserPoolId=pool, Username=name))
    assert gone == ("UserNotFoundException", "User does not exist."), (
        f"reading the deleted user answered {gone!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

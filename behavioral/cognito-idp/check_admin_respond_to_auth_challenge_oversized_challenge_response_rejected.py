"""admin-respond-to-auth-challenge-oversized-challenge-response-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-respond-to-auth-challenge-oversized-challenge-response-rejected"
GROUP = "challenges"
SERVICES = ["cognito-idp"]

_CEILING = 131072


def _refusal(call):
    """The (code, message) ``call`` is refused with; an accepted call raises."""
    try:
        out = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted; response keys {sorted(out)!r}")


def _drop_pool(idp, pool_id):
    def undo():
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A NEW_PASSWORD_REQUIRED answer whose value exceeds 131072 characters is refused as
    malformed and one at 131072 is refused as a password too long; neither spends the
    session, which then completes sign-in with a valid password.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-newpw-size"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))
    app_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="first-sign-in-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    member = "martha-rivera"
    temporary = f"Tmp-{ctx.unique_name('t')[-12:]}-Ha3!"
    idp.admin_create_user(
        UserPoolId=pool_id, Username=member, TemporaryPassword=temporary,
        MessageAction="SUPPRESS",
    )
    started = idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=app_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": member, "PASSWORD": temporary},
    )
    assert started["ChallengeName"] == "NEW_PASSWORD_REQUIRED", (
        f"a temporary password led to challenge {started.get('ChallengeName')!r}"
    )
    session = started["Session"]

    def answer(new_password):
        return idp.admin_respond_to_auth_challenge(
            UserPoolId=pool_id,
            ClientId=app_id,
            ChallengeName="NEW_PASSWORD_REQUIRED",
            Session=session,
            ChallengeResponses={"USERNAME": member, "NEW_PASSWORD": new_password},
        )

    over = _refusal(lambda: answer("Aa1!" + "x" * (_CEILING - 3)))
    assert over == (
        "InvalidParameterException",
        "1 validation error detected: Value at 'challengeResponses' failed to satisfy "
        "constraint: Map value must satisfy constraint: [Member must have length less than or "
        "equal to 131072, Member must have length greater than or equal to 0]",
    ), f"a {_CEILING + 1}-character NEW_PASSWORD was refused with {over!r}"

    at_ceiling = _refusal(lambda: answer("Aa1!" + "x" * (_CEILING - 4)))
    assert at_ceiling == (
        "InvalidParameterException",
        "Invalid attributes given, new password is too long",
    ), f"a {_CEILING}-character NEW_PASSWORD was refused with {at_ceiling!r}"

    pending = idp.admin_get_user(UserPoolId=pool_id, Username=member)["UserStatus"]
    assert pending == "FORCE_CHANGE_PASSWORD", (
        f"after two refused answers the user status is {pending!r}"
    )

    final = f"New-{ctx.unique_name('n')[-12:]}-Qp8!"
    done = answer(final)
    assert done["AuthenticationResult"]["AccessToken"].count(".") == 2, (
        f"the valid answer returned {sorted(done)!r}"
    )
    confirmed = idp.admin_get_user(UserPoolId=pool_id, Username=member)["UserStatus"]
    assert confirmed == "CONFIRMED", f"after the valid answer the user status is {confirmed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

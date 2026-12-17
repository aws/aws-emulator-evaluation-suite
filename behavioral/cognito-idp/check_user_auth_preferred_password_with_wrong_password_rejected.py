"""user-auth-preferred-password-with-wrong-password-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-auth-preferred-password-with-wrong-password-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

GOOD_PASSPHRASE = "Lantern-Orchard-73^drift"
BAD_PASSPHRASE = "Lantern-Orchard-74^drift"


def _refusal(call):
    """The (code, message) a refused call raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {sorted(answer)!r}")


def _remove_pool(idp, pool_id):
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """USER_AUTH naming PREFERRED_CHALLENGE PASSWORD with a wrong password is refused with no
    challenge or tokens, while the same request carrying the right password signs the user in.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-uapw-"),
        UserPoolTier="ESSENTIALS",
        DeletionProtection="INACTIVE",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _remove_pool(idp, pid))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=ctx.unique_name("sim2real-uapw-app-"),
        ExplicitAuthFlows=["ALLOW_USER_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    login = ctx.unique_name("uapw-member-")
    idp.admin_create_user(UserPoolId=pool_id, Username=login, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=login, Password=GOOD_PASSPHRASE, Permanent=True
    )

    def preferred_password(secret):
        return idp.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_AUTH",
            AuthParameters={"USERNAME": login, "PREFERRED_CHALLENGE": "PASSWORD",
                            "PASSWORD": secret},
        )

    refused = _refusal(lambda: preferred_password(BAD_PASSPHRASE))
    assert refused == ("NotAuthorizedException", "Incorrect username or password."), (
        f"a wrong password under PREFERRED_CHALLENGE PASSWORD answered {refused!r}"
    )

    status = idp.admin_get_user(UserPoolId=pool_id, Username=login)["UserStatus"]
    assert status == "CONFIRMED", f"the refused sign-in left the user in status {status!r}"

    accepted = preferred_password(GOOD_PASSPHRASE)
    assert "ChallengeName" not in accepted, (
        f"the right password still drew challenge {accepted.get('ChallengeName')!r}"
    )
    tokens = accepted.get("AuthenticationResult") or {}
    assert {"AccessToken", "IdToken", "RefreshToken"} <= set(tokens), (
        f"the right password returned token fields {sorted(tokens)!r}"
    )
    me = idp.get_user(AccessToken=tokens["AccessToken"])
    assert me["Username"] == login, "the issued access token resolves to a different user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

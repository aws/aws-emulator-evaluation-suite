"""user-auth-rejected-after-client-drops-allow-user-auth."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "user-auth-rejected-after-client-drops-allow-user-auth"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

SECRET = "Maple-Signal-39&dune"
WITH_CHOICE = ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_AUTH", "ALLOW_USER_PASSWORD_AUTH"]
WITHOUT_CHOICE = ["ALLOW_REFRESH_TOKEN_AUTH", "ALLOW_USER_PASSWORD_AUTH"]
REFUSED = ("InvalidParameterException", "USER_AUTH flow not enabled for this client")


def _until(probe, what, budget_s=90.0):
    """Re-run ``probe`` every 2 s until it returns a truthy value; raise once ``budget_s`` passes."""
    deadline = time.monotonic() + budget_s
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f} s")
        time.sleep(2)


def _drop_pool(idp, pool_id):
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Choice-based USER_AUTH sign-in is refused once the app client drops ALLOW_USER_AUTH, the
    client's password flow keeps working, and USER_AUTH signs in again after the flow is restored.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-selection-sdk.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-uaoff-"),
        UserPoolTier="ESSENTIALS",
        Policies={"SignInPolicy": {"AllowedFirstAuthFactors": ["PASSWORD"]}},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _drop_pool(idp, pid))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-uaoff-app-"),
        ExplicitAuthFlows=WITH_CHOICE,
    )["UserPoolClient"]["ClientId"]
    user = ctx.unique_name("uaoff-user-")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=SECRET, Permanent=True)

    def choice_sign_in():
        return idp.initiate_auth(
            ClientId=client_id, AuthFlow="USER_AUTH",
            AuthParameters={"USERNAME": user, "PREFERRED_CHALLENGE": "PASSWORD",
                            "PASSWORD": SECRET},
        )

    def owner(result):
        return idp.get_user(AccessToken=result["AuthenticationResult"]["AccessToken"])["Username"]

    assert owner(choice_sign_in()) == user, "USER_AUTH issued a token for a different user"

    idp.update_user_pool_client(
        UserPoolId=pool_id, ClientId=client_id, ExplicitAuthFlows=WITHOUT_CHOICE
    )
    stored = idp.describe_user_pool_client(UserPoolId=pool_id, ClientId=client_id)
    flows = sorted(stored["UserPoolClient"]["ExplicitAuthFlows"])
    assert flows == WITHOUT_CHOICE, f"the updated client stores flows {flows!r}"

    def refused():
        try:
            out = choice_sign_in()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        assert "AuthenticationResult" in out, f"USER_AUTH answered {sorted(out)!r}"
        return None

    got = _until(refused, "a refusal of USER_AUTH after dropping ALLOW_USER_AUTH")
    assert got == REFUSED, f"USER_AUTH on a client without ALLOW_USER_AUTH answered {got!r}"

    password = idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": SECRET},
    )
    assert owner(password) == user, "USER_PASSWORD_AUTH stopped working with ALLOW_USER_AUTH gone"

    idp.update_user_pool_client(
        UserPoolId=pool_id, ClientId=client_id, ExplicitAuthFlows=WITH_CHOICE
    )

    def accepted():
        try:
            return choice_sign_in()
        except ClientError as exc:
            if (exc.response["Error"]["Code"], exc.response["Error"]["Message"]) != REFUSED:
                raise
            return None

    again = _until(accepted, "USER_AUTH accepted after restoring ALLOW_USER_AUTH")
    assert owner(again) == user, "the restored USER_AUTH issued a token for a different user"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

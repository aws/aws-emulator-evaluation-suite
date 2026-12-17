"""phone-alias-pool-signs-in-by-verified-phone-but-never-by-email-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "phone-alias-pool-signs-in-by-verified-phone-but-never-by-email-rejected"
GROUP = "alias-sign-in"
SERVICES = ["cognito-idp"]

_PASS = "Phone-Alias-4k#"
_PHONE = "+12065550147"
_MISSING = ("UserNotFoundException", "User does not exist.")


def _drop_pool(idp, pool_id: str):
    """Delete the pool; only its own not-found answer means it is already gone."""

    def undo() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _refused(fn) -> tuple:
    """(code, message) of the refusal ``fn`` raises; an accepted call fails the check."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refused sign-in, but it returned {sorted(resp)!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """In a pool whose only alias is phone_number, a verified email never signs in, the phone signs
    in only once phone_number_verified is true, and then resolves to the same user as the username.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-attributes.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-phone-alias-"),
        AliasAttributes=["phone_number"],
        Policies={
            "PasswordPolicy": {
                "MinimumLength": 8,
                "RequireUppercase": True,
                "RequireLowercase": True,
                "RequireNumbers": True,
                "RequireSymbols": True,
            }
        },
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))

    app = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="phone-alias-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        PreventUserExistenceErrors="LEGACY",
    )["UserPoolClient"]["ClientId"]

    def login(name):
        return idp.admin_initiate_auth(
            UserPoolId=pool_id,
            ClientId=app,
            AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": name, "PASSWORD": _PASS},
        )["AuthenticationResult"]

    def who(result) -> tuple:
        user = idp.get_user(AccessToken=result["AccessToken"])
        return user["Username"], {a["Name"]: a["Value"] for a in user["UserAttributes"]}["sub"]

    member = ctx.unique_name("caller-")
    mail = f"{member}@example.net"
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=member,
        MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "email", "Value": mail},
            {"Name": "email_verified", "Value": "true"},
            {"Name": "phone_number", "Value": _PHONE},
            {"Name": "phone_number_verified", "Value": "false"},
        ],
    )
    idp.admin_set_user_password(UserPoolId=pool_id, Username=member, Password=_PASS, Permanent=True)

    # Control: the username signs in, and fixes the sub every alias must resolve to.
    baseline = who(login(member))
    assert baseline[0] == member, f"username sign-in resolved to {baseline[0]!r}"

    got = _refused(lambda: login(mail))
    assert got == _MISSING, f"a verified email that is not a pool alias signed in or gave {got!r}"
    got = _refused(lambda: login(_PHONE))
    assert got == _MISSING, f"an unverified phone alias should not sign in: got {got!r}"

    idp.admin_update_user_attributes(
        UserPoolId=pool_id,
        Username=member,
        UserAttributes=[{"Name": "phone_number_verified", "Value": "true"}],
    )
    stored = {
        a["Name"]: a["Value"]
        for a in idp.admin_get_user(UserPoolId=pool_id, Username=member)["UserAttributes"]
    }
    assert stored.get("phone_number_verified") == "true", (
        f"phone_number_verified should read back true, got {stored.get('phone_number_verified')!r}"
    )

    by_phone = who(login(_PHONE))
    assert by_phone == baseline, (
        f"the verified phone should sign in as the same user: username {by_phone[0]!r}, "
        f"same sub: {by_phone[1] == baseline[1]}"
    )

    got = _refused(lambda: login(mail))
    assert got == _MISSING, f"the email still is no alias once the phone verifies; got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

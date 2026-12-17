"""email-alias-signs-in-only-while-email-verified-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "email-alias-signs-in-only-while-email-verified-rejected"
GROUP = "alias-sign-in"
SERVICES = ["cognito-idp"]

_SECRET = "Alias-Gate-7q!"
_POLICY = {
    "PasswordPolicy": {
        "MinimumLength": 8,
        "RequireUppercase": False,
        "RequireLowercase": False,
        "RequireNumbers": False,
        "RequireSymbols": False,
    }
}
_NO_SUCH_USER = ("UserNotFoundException", "User does not exist.")


def _gone_ok(undo):
    """Run ``undo``; a pool that is already gone counts as deleted, any other error raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _refusal(fn) -> tuple:
    """(code, message) that ``fn`` raised; a call that succeeds fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"sign-in was expected to be refused but returned keys {sorted(out)!r}")


def _sign_in(idp, pool_id, client_id, login):
    return idp.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": login, "PASSWORD": _SECRET},
    )


def _mark_email(idp, pool_id, username, verified: str) -> None:
    idp.admin_update_user_attributes(
        UserPoolId=pool_id,
        Username=username,
        UserAttributes=[{"Name": "email_verified", "Value": verified}],
    )


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """In an email-alias pool the email signs in only while email_verified is true: refused before
    verification, accepted as the same user after it, and refused again once marked unverified.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-attributes.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-alias-gate-"),
        AliasAttributes=["email"],
        Policies=_POLICY,
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_gone_ok(lambda: idp.delete_user_pool(UserPoolId=pool_id)))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="alias-gate-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
        PreventUserExistenceErrors="LEGACY",
    )["UserPoolClient"]["ClientId"]

    username = ctx.unique_name("member-")
    email = f"{username}@example.com"
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "email", "Value": email},
            {"Name": "email_verified", "Value": "false"},
        ],
    )
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=_SECRET, Permanent=True
    )
    attrs = {
        a["Name"]: a["Value"]
        for a in idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]
    }
    sub = attrs["sub"]
    assert (attrs.get("email"), attrs.get("email_verified")) == (email, "false"), (
        f"the user should hold its email unverified, got {attrs.get('email')!r}/"
        f"{attrs.get('email_verified')!r}"
    )

    # Control: the username itself signs in with the same password.
    by_name = _sign_in(idp, pool_id, client_id, username)["AuthenticationResult"]
    me = idp.get_user(AccessToken=by_name["AccessToken"])
    assert me["Username"] == username, f"username sign-in resolved to {me['Username']!r}"

    got = _refusal(lambda: _sign_in(idp, pool_id, client_id, email))
    assert got == _NO_SUCH_USER, f"an unverified email alias should not sign in: got {got!r}"

    _mark_email(idp, pool_id, username, "true")
    by_email = _sign_in(idp, pool_id, client_id, email)["AuthenticationResult"]
    owner = idp.get_user(AccessToken=by_email["AccessToken"])
    owner_sub = {a["Name"]: a["Value"] for a in owner["UserAttributes"]}.get("sub")
    assert (owner["Username"], owner_sub == sub) == (username, True), (
        f"the verified email should sign in as its holder; got username {owner['Username']!r}, "
        f"same sub: {owner_sub == sub}"
    )

    _mark_email(idp, pool_id, username, "false")
    got = _refusal(lambda: _sign_in(idp, pool_id, client_id, email))
    assert got == _NO_SUCH_USER, f"an email marked unverified should stop signing in: got {got!r}"

    again = _sign_in(idp, pool_id, client_id, username)["AuthenticationResult"]
    assert idp.get_user(AccessToken=again["AccessToken"])["Username"] == username, (
        "the username should still sign in after the email alias is withdrawn"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

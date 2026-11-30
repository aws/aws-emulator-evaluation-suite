"""initiate-auth-refuses-the-admin-password-flow-whatever-the-password-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "initiate-auth-refuses-the-admin-password-flow-whatever-the-password-rejected"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

_SECRET = "Plain-Text-Sign1n!"
_WRONG = "Plain-Text-Sign1n?"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(out)!r}")


def _teardown(undo, *gone: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """InitiateAuth refuses the ADMIN_USER_PASSWORD_AUTH flow with right and wrong passwords alike,
    while USER_PASSWORD_AUTH on the same client signs the same user in and still grades the password,
    and AdminInitiateAuth signs that user in through the same flow on the same client.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_InitiateAuth.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-adminflow-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="password-flows",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_USER_PASSWORD_AUTH",
                           "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    user = "flow-tester"
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=user, Password=_SECRET,
                                Permanent=True)

    expected = ("InvalidParameterException", "Initiate Auth method not supported.")
    for password in (_SECRET, _WRONG):
        got = _refusal(lambda pw=password: idp.initiate_auth(
            ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": user, "PASSWORD": pw}))
        assert got == expected, (
            f"InitiateAuth with ADMIN_USER_PASSWORD_AUTH answered {got!r}, expected {expected!r}"
        )

    wrong = _refusal(lambda: idp.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _WRONG}))
    assert wrong == ("NotAuthorizedException", "Incorrect username or password."), (
        f"USER_PASSWORD_AUTH with a wrong password answered {wrong!r}"
    )

    ok = idp.initiate_auth(ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
                           AuthParameters={"USERNAME": user, "PASSWORD": _SECRET})
    assert "ChallengeName" not in ok, f"neighbour flow raised challenge {ok.get('ChallengeName')!r}"
    access = ok["AuthenticationResult"]["AccessToken"]
    me = idp.get_user(AccessToken=access)
    assert me["Username"] == user, f"the neighbour flow's token belongs to {me['Username']!r}"

    # The client allows the flow: the same credentials sign in through AdminInitiateAuth.
    admin = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": user, "PASSWORD": _SECRET})
    assert "ChallengeName" not in admin, (
        f"AdminInitiateAuth raised challenge {admin.get('ChallengeName')!r}"
    )
    owner = idp.get_user(AccessToken=admin["AuthenticationResult"]["AccessToken"])["Username"]
    assert owner == user, f"the AdminInitiateAuth token belongs to {owner!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

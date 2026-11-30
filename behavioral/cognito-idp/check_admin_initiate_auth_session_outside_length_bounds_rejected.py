"""admin-initiate-auth-session-outside-length-bounds-rejected."""
from __future__ import annotations

import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'admin-initiate-auth-session-outside-length-bounds-rejected'
GROUP = 'sign-in'
SERVICES = ['cognito-idp']

_SESSION_RULE = "1 validation error detected: Value at 'session' failed to satisfy constraint: "


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; raises if the call succeeds."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {sorted(answer)!r}")


def _drop_pool(idp, pool_id: str):
    def undo() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AdminInitiateAuth refuses a Session under 20 or over 4096 characters, while a password
    sign-in carrying a 20-character Session, or none, issues an access token GetUser accepts.
    """
    # The SDK's own bounds check is off so the out-of-range Session values reach the service.
    idp = ctx.client("cognito-idp", config=Config(parameter_validation=False))
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-aia-sess-"), UserPoolTier="LITE",
        UserPoolTags={"sim2real": "sign-in"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="sim2real-admin-signin",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = "sim2real-member"
    secret = f"Sx9!{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=secret,
                                Permanent=True)

    def sign_in(**extra):
        return idp.admin_initiate_auth(
            UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": secret}, **extra,
        )

    def token_owner(answer) -> str:
        return idp.get_user(AccessToken=answer["AuthenticationResult"]["AccessToken"])["Username"]

    owner = token_owner(sign_in())
    assert owner == username, f"the Session-less sign-in's access token resolved to {owner!r}"

    got = _refusal(lambda: sign_in(Session="s" * 19))
    assert got == ("InvalidParameterException",
                   _SESSION_RULE + "Member must have length greater than or equal to 20"), (
        f"a 19-character Session was refused with {got!r}"
    )
    got = _refusal(lambda: sign_in(Session="s" * 4097))
    assert got == ("InvalidParameterException",
                   _SESSION_RULE + "Member must have length less than or equal to 4096"), (
        f"a 4097-character Session was refused with {got!r}"
    )

    owner = token_owner(sign_in(Session="s" * 20))
    assert owner == username, f"the sign-in with a 20-character Session resolved to {owner!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

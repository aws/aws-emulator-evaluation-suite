"""associate-software-token-deleted-app-client-token-not-found."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-software-token-deleted-app-client-token-not-found"
GROUP = "auth-state"
SERVICES = ["cognito-idp"]

_PASS = "Wn4-Hc8q-Zt3e"
_MEMBER = "totp-member"
_BASE32 = re.compile(r"^[A-Z2-7]{16,}$")


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned keys {sorted(answer)!r}")


def _gone(fn):
    """Return quietly when ``fn`` answers not-found; raise anything else."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _app(cip, pool_id, label):
    return cip.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=label,
        GenerateSecret=False,
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]


def _token(cip, pool_id, client_id):
    return cip.admin_initiate_auth(
        UserPoolId=pool_id,
        ClientId=client_id,
        AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": _MEMBER, "PASSWORD": _PASS},
    )["AuthenticationResult"]["AccessToken"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateSoftwareToken with an access token issued through an app client that was since
    deleted answers ResourceNotFoundException naming that client, while the same user's token
    from a surviving client is still issued a TOTP secret, before and after the refusal."""
    cip = ctx.client("cognito-idp")

    pool_id = cip.create_user_pool(
        PoolName=ctx.unique_name("totpclient-"),
        DeletionProtection="INACTIVE",
        UserPoolTags={"purpose": "associate-software-token-deleted-client"},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda: _gone(lambda: cip.delete_user_pool(UserPoolId=pool_id)))
    cip.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        MfaConfiguration="OPTIONAL",
        SoftwareTokenMfaConfiguration={"Enabled": True},
    )

    kept_client = _app(cip, pool_id, "kept-app")
    dropped_client = _app(cip, pool_id, "dropped-app")

    cip.admin_create_user(UserPoolId=pool_id, Username=_MEMBER, MessageAction="SUPPRESS", TemporaryPassword=_PASS)
    cip.admin_set_user_password(UserPoolId=pool_id, Username=_MEMBER, Password=_PASS, Permanent=True)
    kept_token = _token(cip, pool_id, kept_client)
    dropped_token = _token(cip, pool_id, dropped_client)

    # Positive control: both tokens are live while both clients exist.
    for label, token in (("kept", kept_token), ("dropped", dropped_token)):
        secret = cip.associate_software_token(AccessToken=token)["SecretCode"]
        assert _BASE32.match(secret), f"the {label} client's token got a TOTP secret not shaped as base32: length {len(secret)}"

    cip.delete_user_pool_client(UserPoolId=pool_id, ClientId=dropped_client)
    described = _refusal(lambda: cip.describe_user_pool_client(UserPoolId=pool_id, ClientId=dropped_client))
    assert described == ("ResourceNotFoundException", "User pool client does not exist."), (
        "DescribeUserPoolClient on the deleted client should answer ResourceNotFoundException "
        "'User pool client does not exist.', "
        f"got {described!r}"
    )

    refused = _refusal(lambda: cip.associate_software_token(AccessToken=dropped_token))
    missing = f"User pool client {dropped_client} does not exist."
    assert refused == ("ResourceNotFoundException", missing), (
        "AssociateSoftwareToken with a token from the deleted client should answer ResourceNotFoundException "
        f"{missing!r}, got {refused!r}"
    )

    # The refusal is scoped to the deleted client: the surviving client's token still associates.
    again = cip.associate_software_token(AccessToken=kept_token)["SecretCode"]
    assert _BASE32.match(again), f"the surviving client's token got a malformed TOTP secret: length {len(again)}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

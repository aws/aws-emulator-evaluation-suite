"""unsigned-admin-initiate-auth-rejected."""
from __future__ import annotations

import re
import uuid

from botocore import UNSIGNED
from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'unsigned-admin-initiate-auth-rejected'
GROUP = 'auth'
SERVICES = ['cognito-idp']


def _drop_pool(idp, pool_id: str):
    def _go() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return _go


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """AdminInitiateAuth sent without a SigV4 signature is refused MissingAuthenticationToken, while the
    same request signed issues tokens and the public InitiateAuth for that user needs no signature.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_AdminInitiateAuth.html
    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/authentication-flows-public-server-side.html
    """
    idp = ctx.client("cognito-idp")
    anonymous = ctx.client("cognito-idp", config=Config(signature_version=UNSIGNED))
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-unsigned-"), UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9A-Za-z]+", pool_id), (
        f"CreateUserPool returned an Id not of the form {ctx.region}_<alphanumeric>, {len(pool_id)} chars"
    )
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="server-side",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_USER_PASSWORD_AUTH",
                           "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), (
        f"CreateUserPoolClient returned a ClientId outside [\\w+]{{1,128}}, {len(client_id)} chars"
    )
    username = f"signer-{uuid.uuid4().hex[:10]}"
    password = f"Hv3&{uuid.uuid4().hex}"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
                          TemporaryPassword=f"Tq8@{uuid.uuid4().hex}")
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)
    request = {"UserPoolId": pool_id, "ClientId": client_id,
               "AuthFlow": "ADMIN_USER_PASSWORD_AUTH",
               "AuthParameters": {"USERNAME": username, "PASSWORD": password}}

    # Positive control first: the signed request on the same pool, user and body.
    issued = idp.admin_initiate_auth(**request).get("AuthenticationResult") or {}
    assert "AccessToken" in issued, f"signed AdminInitiateAuth returned keys {sorted(issued)!r}"
    who = idp.get_user(AccessToken=issued["AccessToken"])["Username"]
    assert who == username, f"the signed request's token belongs to {who!r}, not {username!r}"

    # The same request with no signature, sent once.
    try:
        anonymous.admin_initiate_auth(**request)
    except ClientError as exc:
        err = exc.response["Error"]
        got = (exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message"))
    else:
        raise AssertionError("unsigned AdminInitiateAuth was accepted")
    assert got == (400, "MissingAuthenticationTokenException", "Missing Authentication Token"), (
        f"unsigned AdminInitiateAuth answered {got!r}"
    )

    public = anonymous.initiate_auth(
        ClientId=client_id, AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    ).get("AuthenticationResult") or {}
    assert "AccessToken" in public, f"unsigned InitiateAuth returned keys {sorted(public)!r}"
    owner = idp.get_user(AccessToken=public["AccessToken"])["Username"]
    assert owner == username, f"the unsigned InitiateAuth token belongs to {owner!r}, not {username!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

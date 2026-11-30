"""initiate-auth-encoded-data-over-131072-chars-rejected."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "initiate-auth-encoded-data-over-131072-chars-rejected"
GROUP = "sign-in"
SERVICES = ["cognito-idp"]

_ENCODED_MAX = 131072


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the sign-in was expected to be refused but returned {sorted(answer)!r}")


def _drop_pool(idp, pool_id):
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _claims(jwt):
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


@tags(
    "axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A password sign-in carrying UserContextData.EncodedData of 131072 characters issues
    tokens for the user; one character more is refused on length and issues none."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-ctxdata-"),
        UserPoolTier="LITE",
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda: _drop_pool(idp, pool_id))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sim2real-ctxdata-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    username = "mary.major"
    password = "Mm" + ctx.unique_name("s-") + "4#"
    idp.admin_create_user(UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS")
    idp.admin_set_user_password(
        UserPoolId=pool_id, Username=username, Password=password, Permanent=True
    )
    sub = {
        a["Name"]: a["Value"]
        for a in idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]
    }["sub"]

    def sign_in(encoded):
        return idp.initiate_auth(
            ClientId=client_id,
            AuthFlow="USER_PASSWORD_AUTH",
            AuthParameters={"USERNAME": username, "PASSWORD": password},
            UserContextData={"EncodedData": encoded},
        )

    granted = sign_in("d" * _ENCODED_MAX)["AuthenticationResult"]
    claims = _claims(granted["IdToken"])
    assert claims.get("sub") == sub and claims.get("cognito:username") == username, (
        f"the ID token names sub/username {claims.get('sub') == sub!r}/"
        f"{claims.get('cognito:username')!r}, expected the signed-in user"
    )
    assert claims.get("aud") == client_id, "the ID token audience is not the app client"

    got = _refusal(lambda: sign_in("d" * (_ENCODED_MAX + 1)))
    want = (
        "InvalidParameterException",
        "1 validation error detected: Value at 'userContextData.encodedData' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_ENCODED_MAX}",
    )
    assert got == want, (
        f"a 131073-character EncodedData got {got[0]!r} / {got[1][:300]!r}, expected {want!r}"
    )

    again = sign_in("")["AuthenticationResult"]
    assert _claims(again["AccessToken"]).get("username") == username, (
        "a sign-in with empty EncodedData after the refusal did not issue the user's access token"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

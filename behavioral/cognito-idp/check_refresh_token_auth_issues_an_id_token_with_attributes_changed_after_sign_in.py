"""refresh-token-auth-issues-an-id-token-with-attributes-changed-after-sign-in."""
from __future__ import annotations

import base64
import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refresh-token-auth-issues-an-id-token-with-attributes-changed-after-sign-in"
GROUP = "auth-flows"
SERVICES = ["cognito-idp"]

KEY = "Refresh-Claims-8Hm!tb"
FLOW_SET = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"]
NAME_AT_SIGN_IN = "Ingrid"
NAME_AFTER_EDIT = "Margarethe"


def _claims(jwt: str) -> dict:
    """The decoded payload segment of a JWT."""
    body = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))


def _when_absent(delete, *gone_codes):
    def attempt():
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return attempt


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "plane:data", "dp:api")
def run(ctx) -> None:
    """REFRESH_TOKEN_AUTH re-reads the user: an attribute changed after sign-in appears in the refreshed
    ID token and in GetUser for the same subject, though the sign-in ID token carried the old value.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-rfclaims-"),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_when_absent(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))
    app = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-rfclaims-app-"), ExplicitAuthFlows=FLOW_SET
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_when_absent(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=app), "ResourceNotFoundException"
    ))

    who = ctx.unique_name("refresher-")
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=who,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "given_name", "Value": NAME_AT_SIGN_IN}],
    )
    ctx.on_cleanup(_when_absent(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=who),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=who, Password=KEY, Permanent=True)

    signed_in = idp.initiate_auth(
        ClientId=app, AuthFlow="USER_PASSWORD_AUTH", AuthParameters={"USERNAME": who, "PASSWORD": KEY}
    )["AuthenticationResult"]
    original = _claims(signed_in["IdToken"])
    assert original.get("given_name") == NAME_AT_SIGN_IN, (
        f"the sign-in ID token carries given_name {original.get('given_name')!r}, expected {NAME_AT_SIGN_IN!r}"
    )

    idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=who, UserAttributes=[{"Name": "given_name", "Value": NAME_AFTER_EDIT}]
    )

    refreshed = idp.initiate_auth(
        ClientId=app,
        AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": signed_in["RefreshToken"]},
    )
    assert "ChallengeName" not in refreshed, f"REFRESH_TOKEN_AUTH returned challenge {refreshed.get('ChallengeName')!r}"
    result = refreshed["AuthenticationResult"]
    renewed = _claims(result["IdToken"])
    assert renewed.get("given_name") == NAME_AFTER_EDIT, (
        f"the refreshed ID token carries given_name {renewed.get('given_name')!r}, expected {NAME_AFTER_EDIT!r}"
    )
    assert renewed["sub"] == original["sub"], "the refreshed ID token names a different subject than the sign-in"
    assert renewed["aud"] == app, "the refreshed ID token's audience is not the client that refreshed it"

    attrs = {a["Name"]: a["Value"] for a in idp.get_user(AccessToken=result["AccessToken"])["UserAttributes"]}
    assert attrs.get("given_name") == NAME_AFTER_EDIT, (
        f"GetUser with the refreshed access token reads given_name {attrs.get('given_name')!r}"
    )
    assert attrs.get("sub") == original["sub"], "GetUser with the refreshed access token reads another subject"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

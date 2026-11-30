"""admin-deleted-attribute-absent-from-next-id-token-while-session-survives."""
from __future__ import annotations

import base64
import json
import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-deleted-attribute-absent-from-next-id-token-while-session-survives"
GROUP = "token-claims"
SERVICES = ["cognito-idp"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _claims(jwt: str) -> dict:
    """The decoded payload segment of a compact JWT."""
    segment = jwt.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Deleting a user attribute leaves the live session usable, and the next ID token minted from
    the same refresh token omits the deleted claim while keeping the untouched ones.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-del-claim-"),
        UserPoolTier="LITE",
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sim2real-del-claim-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    username = "paulo.santos"
    password = "Pw1!" + secrets.token_urlsafe(12)
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "nickname", "Value": "paulo"},
                        {"Name": "family_name", "Value": "Santos"}],
    )
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)

    first = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]
    before = _claims(first["IdToken"])
    assert (before.get("nickname"), before.get("family_name")) == ("paulo", "Santos"), (
        f"first ID token nickname/family_name {before.get('nickname')!r}/"
        f"{before.get('family_name')!r}, expected 'paulo'/'Santos'"
    )

    idp.admin_delete_user_attributes(UserPoolId=pool_id, Username=username,
                                     UserAttributeNames=["nickname"])
    stored = {a["Name"]: a["Value"] for a in idp.get_user(AccessToken=first["AccessToken"])
              ["UserAttributes"]}
    assert "nickname" not in stored and stored.get("family_name") == "Santos", (
        f"GetUser on the pre-delete session shows {sorted(stored)!r}; expected nickname gone and "
        "family_name kept"
    )

    renewed = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={"REFRESH_TOKEN": first["RefreshToken"]},
    )["AuthenticationResult"]
    after = _claims(renewed["IdToken"])
    assert "nickname" not in after, (
        f"refreshed ID token still carries nickname={after.get('nickname')!r}"
    )
    assert after.get("family_name") == "Santos", (
        f"refreshed ID token family_name {after.get('family_name')!r}, expected 'Santos'"
    )
    assert after["sub"] == before["sub"], "refreshed ID token names a different sub"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

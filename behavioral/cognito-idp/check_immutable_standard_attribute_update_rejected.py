"""immutable-standard-attribute-update-rejected."""
from __future__ import annotations

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "immutable-standard-attribute-update-rejected"
GROUP = "attribute-schema"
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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _attrs(idp, pool_id: str, username: str) -> dict[str, str]:
    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    return {a["Name"]: a["Value"] for a in user["UserAttributes"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A standard attribute declared immutable keeps the value set at user creation: both the
    admin and the self-service update are refused, while a mutable neighbour still updates.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-immut-std-"),
        UserPoolTier="LITE",
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
        Schema=[
            {"Name": "given_name", "AttributeDataType": "String", "Mutable": False},
            {"Name": "family_name", "AttributeDataType": "String", "Mutable": True},
        ],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    schema = {a["Name"]: a for a in idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
              ["SchemaAttributes"]}
    assert schema["given_name"]["Mutable"] is False, (
        f"given_name schema read back Mutable={schema['given_name'].get('Mutable')!r}"
    )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sim2real-immut-std-app",
        ExplicitAuthFlows=["ALLOW_ADMIN_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    ctx.on_cleanup(_teardown(
        lambda: idp.delete_user_pool_client(UserPoolId=pool_id, ClientId=client_id),
        "ResourceNotFoundException",
    ))

    username = "jane.doe"
    password = "Pw1!" + secrets.token_urlsafe(12)
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "given_name", "Value": "Jane"},
                        {"Name": "family_name", "Value": "Doe"}],
    )
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))
    idp.admin_set_user_password(UserPoolId=pool_id, Username=username, Password=password,
                                Permanent=True)
    seeded = _attrs(idp, pool_id, username)
    assert (seeded.get("given_name"), seeded.get("family_name")) == ("Jane", "Doe"), (
        f"AdminCreateUser stored given_name/family_name {seeded!r}"
    )

    refused = ("InvalidParameterException", "user.given_name: Attribute cannot be updated.\n")
    got = _refusal(lambda: idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=username,
        UserAttributes=[{"Name": "given_name", "Value": "Mary"}],
    ))
    assert got == refused, f"admin update of immutable given_name: expected {refused!r}, got {got!r}"

    token = idp.admin_initiate_auth(
        UserPoolId=pool_id, ClientId=client_id, AuthFlow="ADMIN_USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
    )["AuthenticationResult"]["AccessToken"]
    got = _refusal(lambda: idp.update_user_attributes(
        AccessToken=token, UserAttributes=[{"Name": "given_name", "Value": "Mary"}],
    ))
    assert got == refused, (
        f"self-service update of immutable given_name: expected {refused!r}, got {got!r}"
    )

    idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=username,
        UserAttributes=[{"Name": "family_name", "Value": "Major"}],
    )
    final = {a["Name"]: a["Value"] for a in idp.get_user(AccessToken=token)["UserAttributes"]}
    assert (final.get("given_name"), final.get("family_name")) == ("Jane", "Major"), (
        f"after the refused and the accepted update GetUser shows {final!r}, "
        "expected given_name 'Jane' kept and family_name 'Major'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

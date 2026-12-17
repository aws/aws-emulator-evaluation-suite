"""sign-up-with-attribute-outside-client-write-attributes-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sign-up-with-attribute-outside-client-write-attributes-rejected"
GROUP = "attribute-permissions"
SERVICES = ["cognito-idp"]

_PASSWORD = "Tundra-Maple-58!"
_MAILBOX = "success@simulator.amazonses.com"
_UNWRITABLE = ("NotAuthorizedException", "A client attempted to write unauthorized attribute", 400)
_NOT_FOUND = ("UserNotFoundException", "User does not exist.", 400)


def _refusal(fn) -> tuple:
    """``(code, message, http_status)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err.get("Code"), err.get("Message"), status
    raise AssertionError(f"expected a refusal, but the call succeeded: keys {sorted(result)!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SignUp through a client whose WriteAttributes omit custom:tenant_id refuses that attribute
    with a 400 NotAuthorizedException and creates no user; the same SignUp without it succeeds.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-attributes.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-writeattr-"),
        UserPoolTags={"sim2real": CHECK},
        Schema=[{"Name": "tenant_id", "AttributeDataType": "String", "Mutable": True}],
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _delete_pool(idp, pid))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"user pool id {pool_id!r} is not <region>_<suffix>"
    )

    client = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="email-writer", WriteAttributes=["email"],
        ReadAttributes=["email", "custom:tenant_id"],
    )["UserPoolClient"]
    client_id = client["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), f"client id {client_id!r} is not a ClientIdType"
    assert client["WriteAttributes"] == ["email"], (
        f"client WriteAttributes {client['WriteAttributes']!r}, expected ['email']"
    )

    got = _refusal(lambda: idp.sign_up(
        ClientId=client_id, Username="tenant-member", Password=_PASSWORD,
        UserAttributes=[
            {"Name": "email", "Value": _MAILBOX},
            {"Name": "custom:tenant_id", "Value": "tenant-a"},
        ],
    ))
    assert got == _UNWRITABLE, f"SignUp writing custom:tenant_id gave {got!r}, expected {_UNWRITABLE!r}"
    missing = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username="tenant-member"))
    assert missing == _NOT_FOUND, f"after the refused SignUp, AdminGetUser gave {missing!r}"

    signed = idp.sign_up(
        ClientId=client_id, Username="tenant-member", Password=_PASSWORD,
        UserAttributes=[{"Name": "email", "Value": _MAILBOX}],
    )
    assert signed["UserConfirmed"] is False, f"SignUp UserConfirmed was {signed['UserConfirmed']!r}"
    sub = signed["UserSub"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", sub), (
        f"UserSub {sub!r} is not a lowercase UUID"
    )

    user = idp.admin_get_user(UserPoolId=pool_id, Username="tenant-member")
    attrs = {a["Name"]: a["Value"] for a in user["UserAttributes"]}
    assert user["UserStatus"] == "UNCONFIRMED", f"signed-up user status {user['UserStatus']!r}"
    assert attrs.get("email") == _MAILBOX and attrs.get("sub") == sub, (
        f"stored attributes {sorted(attrs)!r} do not hold the written email and the returned sub"
    )
    assert "custom:tenant_id" not in attrs, (
        f"custom:tenant_id is stored as {attrs.get('custom:tenant_id')!r} though the client cannot write it"
    )


def _delete_pool(idp, pool_id: str) -> None:
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""custom-string-attribute-length-bounds-rejected-by-admin-create-user."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-string-attribute-length-bounds-rejected-by-admin-create-user"
GROUP = "attribute-schema"
SERVICES = ["cognito-idp"]

_NOT_FOUND = ("UserNotFoundException", "User does not exist.", 400)


def _schema_refusal(rule: str) -> tuple:
    message = (
        "Attributes did not conform to the schema: Custom.User.wallet: This attribute does not "
        f"satisfy the {rule} validation defined in the schema."
    )
    return "InvalidParameterException", message, 400


def _refusal(fn) -> tuple:
    """``(code, message, http_status)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        status = exc.response["ResponseMetadata"]["HTTPStatusCode"]
        return err.get("Code"), err.get("Message"), status
    raise AssertionError(f"expected a refusal, but the call succeeded: keys {sorted(result)!r}")


def _create(idp, pool_id: str, username: str, wallet: str):
    return idp.admin_create_user(
        UserPoolId=pool_id, Username=username, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "custom:wallet", "Value": wallet}],
    )


def _wallet_of(idp, pool_id: str, username: str):
    attrs = idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserAttributes"]
    return next((a["Value"] for a in attrs if a["Name"] == "custom:wallet"), None)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A custom string attribute bounded to 10..64 characters admits values of exactly 10 and 64,
    and AdminCreateUser refuses 5, 9 and 65 with the MIN or MAX length rule, creating no user.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-attributes.html
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-walletlen-"),
        UserPoolTags={"sim2real": CHECK},
        Schema=[{
            "Name": "wallet", "AttributeDataType": "String", "Mutable": True,
            "StringAttributeConstraints": {"MinLength": "10", "MaxLength": "64"},
        }],
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda pid=pool_id: _delete_pool(idp, pid))
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"user pool id {pool_id!r} is not <region>_<suffix>"
    )

    refused = [
        ("holder-short", "short", "MIN_LENGTH_VALIDATION"),
        ("holder-nine", "w" * 9, "MIN_LENGTH_VALIDATION"),
        ("holder-sixty-five", "w" * 65, "MAX_LENGTH_VALIDATION"),
    ]
    for username, wallet, rule in refused:
        got = _refusal(lambda u=username, w=wallet: _create(idp, pool_id, u, w))
        assert got == _schema_refusal(rule), (
            f"a {len(wallet)}-character wallet gave {got!r}, expected {_schema_refusal(rule)!r}"
        )
        missing = _refusal(lambda u=username: idp.admin_get_user(UserPoolId=pool_id, Username=u))
        assert missing == _NOT_FOUND, (
            f"after the refused create of {username!r}, AdminGetUser gave {missing!r}"
        )

    for username, wallet in (("holder-ten", "w" * 10), ("holder-sixty-four", "w" * 64)):
        user = _create(idp, pool_id, username, wallet)["User"]
        assert user["Username"] == username and user["UserStatus"] == "FORCE_CHANGE_PASSWORD", (
            f"a {len(wallet)}-character wallet created {user['Username']!r} in {user['UserStatus']!r}"
        )
        stored = _wallet_of(idp, pool_id, username)
        assert stored == wallet, (
            f"{username!r} stores a wallet of length {len(stored or '')}, expected {len(wallet)}"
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

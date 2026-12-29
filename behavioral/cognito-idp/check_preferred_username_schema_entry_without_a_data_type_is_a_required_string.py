"""preferred-username-schema-entry-without-a-data-type-is-a-required-string."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "preferred-username-schema-entry-without-a-data-type-is-a-required-string"
GROUP = "schema-attributes"
SERVICES = ["cognito-idp"]

_SECRET = "Handle-Holder-9!"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns quietly only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but succeeded: {answer!r}")


def _handle_entry(pool: dict) -> dict:
    entries = [a for a in pool["SchemaAttributes"] if a["Name"] == "preferred_username"]
    assert len(entries) == 1, f"the pool lists {len(entries)} preferred_username schema entries"
    return entries[0]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """A preferred_username Schema entry sent without AttributeDataType is stored as a String, and
    being Required, SignUp refuses a user without it and keeps the value of one that has it.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-settings-attributes.html
    """
    idp = ctx.client("cognito-idp")
    created = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-handle-"),
        Schema=[{"Name": "preferred_username", "Required": True, "Mutable": True}],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = created["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    assert len(pool_id) <= 55 and re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"CreateUserPool answered a pool id of {len(pool_id)} characters, not <region>_<alphanumerics>"
    )
    for source, pool in (("CreateUserPool", created),
                         ("DescribeUserPool", idp.describe_user_pool(UserPoolId=pool_id)["UserPool"])):
        entry = _handle_entry(pool)
        shape = (entry.get("AttributeDataType"), entry.get("Required"), entry.get("Mutable"),
                 "StringAttributeConstraints" in entry, "NumberAttributeConstraints" in entry)
        assert shape == ("String", True, True, True, False), (
            f"{source} lists preferred_username as (type, required, mutable, string constraints, "
            f"number constraints) {shape!r}, expected a required mutable String"
        )

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="handle-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), (
        f"CreateUserPoolClient answered a client id of {len(client_id)} characters off [\\w+]{{1,128}}"
    )
    got = _refusal(lambda: idp.sign_up(ClientId=client_id, Username="handle-missing",
                                       Password=_SECRET, UserAttributes=[]))
    assert got == ("InvalidParameterException",
                   "Attributes did not conform to the schema: "
                   "aws:cognito:system.preferred_username: "
                   "The attribute aws:cognito:system.preferred_username is required"), (
        f"SignUp without the required preferred_username answered {got!r}"
    )
    absent = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username="handle-missing"))
    assert absent == ("UserNotFoundException", "User does not exist."), (
        f"the refused sign-up left a user behind: AdminGetUser answered {absent!r}"
    )

    handle = ctx.unique_name("handle-")
    idp.sign_up(ClientId=client_id, Username="handle-present", Password=_SECRET,
                UserAttributes=[{"Name": "preferred_username", "Value": handle}])
    user = idp.admin_get_user(UserPoolId=pool_id, Username="handle-present")
    stored = {a["Name"]: a["Value"] for a in user["UserAttributes"]}
    assert stored.get("preferred_username") == handle, (
        f"the signed-up user holds preferred_username {stored.get('preferred_username')!r}, "
        f"expected the value sent ({len(handle)} characters)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

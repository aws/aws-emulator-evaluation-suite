"""add-custom-attributes-name-over-twenty-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-custom-attributes-name-over-twenty-chars-rejected"
GROUP = "custom-attribute-limits"
SERVICES = ["cognito-idp"]

_AT_LIMIT = "loyaltytierandregion"   # 20 characters
_OVER_LIMIT = _AT_LIMIT + "x"        # 21 characters
_SHORTEST = "z"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _attr(name: str) -> dict:
    return {"Name": name, "AttributeDataType": "String", "Mutable": True}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Custom attribute names of 1 and 20 characters are added and hold user values, while a
    21-character name is refused and never appears in the pool schema.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-attr-len-"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    idp.add_custom_attributes(UserPoolId=pool_id, CustomAttributes=[_attr(_AT_LIMIT), _attr(_SHORTEST)])

    code, message = _refusal(
        lambda: idp.add_custom_attributes(UserPoolId=pool_id, CustomAttributes=[_attr(_OVER_LIMIT)])
    )
    assert (code, message) == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{_OVER_LIMIT}' at 'customAttributes.1.member.name' "
        "failed to satisfy constraint: Member must have length less than or equal to 20",
    ), f"a 21-character name gave {code!r} / {message!r}"

    schema = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["SchemaAttributes"]
    custom = sorted(a["Name"] for a in schema if a["Name"].startswith("custom:"))
    assert custom == sorted([f"custom:{_AT_LIMIT}", f"custom:{_SHORTEST}"]), (
        f"the pool schema holds custom attributes {custom!r}"
    )

    user = ctx.unique_name("sim2real-attr-user-")
    idp.admin_create_user(
        UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": f"custom:{_AT_LIMIT}", "Value": "gold-west"},
            {"Name": f"custom:{_SHORTEST}", "Value": "1"},
        ],
    )
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=user), "UserNotFoundException"
    ))
    got = {a["Name"]: a["Value"] for a in idp.admin_get_user(UserPoolId=pool_id, Username=user)["UserAttributes"]}
    held = (got.get(f"custom:{_AT_LIMIT}"), got.get(f"custom:{_SHORTEST}"))
    assert held == ("gold-west", "1"), f"the user holds custom values {held!r}"

    unknown = _refusal(lambda: idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=user,
        UserAttributes=[{"Name": f"custom:{_OVER_LIMIT}", "Value": "gold-west"}],
    ))
    assert unknown == (
        "InvalidParameterException",
        f"user.custom:{_OVER_LIMIT}: Attribute does not exist in the schema.\n",
    ), f"writing the refused attribute gave {unknown!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

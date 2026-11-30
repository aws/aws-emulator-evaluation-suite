"""admin-create-user-attribute-name-outside-pattern-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-create-user-attribute-name-outside-pattern-rejected"
GROUP = "user-attributes"
SERVICES = ["cognito-idp"]

# U+200B ZERO WIDTH SPACE is in category Cf, outside every class an attribute name may use.
_ZWSP = "\u200b"
# The pattern AdminCreateUser enforces on an attribute name admits no whitespace.
_NAME_PATTERN = r"[\p{L}\p{M}\p{S}\p{N}\p{P}]+"


def _create(idp, pool_id, attr_name):
    return idp.admin_create_user(
        UserPoolId=pool_id,
        Username="paulo.santos",
        UserAttributes=[{"Name": attr_name, "Value": "Paulo Santos"}],
        MessageAction="SUPPRESS",
    )


def _pattern_refusal(attr_name):
    return (
        "InvalidParameterException",
        f"1 validation error detected: Value '{attr_name}' at 'userAttributes.1.member.name' "
        f"failed to satisfy constraint: Member must satisfy regular expression pattern: "
        f"{_NAME_PATTERN}",
    )


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_pool(idp, pool_id):
    try:
        idp.delete_user_pool(UserPoolId=pool_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AdminCreateUser refuses an attribute name holding a format character or a space on its
    name pattern and creates no user; the same request naming a schema attribute creates it."""
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-attrname-"),
        UserPoolTier="LITE",
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(lambda: _drop_pool(idp, pool_id))

    bad_name = "name" + _ZWSP
    got = _refusal(lambda: _create(idp, pool_id, bad_name))
    assert got == _pattern_refusal(bad_name), (
        f"a format character in the attribute name got {got!r}, "
        f"expected {_pattern_refusal(bad_name)!r}"
    )

    spaced = "given name"
    got = _refusal(lambda: _create(idp, pool_id, spaced))
    assert got == _pattern_refusal(spaced), (
        f"a space in the attribute name got {got!r}, expected {_pattern_refusal(spaced)!r}"
    )

    absent = _refusal(lambda: idp.admin_get_user(UserPoolId=pool_id, Username="paulo.santos"))
    assert absent == ("UserNotFoundException", "User does not exist."), (
        f"after the refusal the user lookup answered {absent!r}"
    )

    _create(idp, pool_id, "name")
    attrs = {
        a["Name"]: a["Value"]
        for a in idp.admin_get_user(UserPoolId=pool_id, Username="paulo.santos")["UserAttributes"]
    }
    assert attrs.get("name") == "Paulo Santos", f"the created user carries attributes {attrs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

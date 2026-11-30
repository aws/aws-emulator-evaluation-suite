"""admin-delete-user-attributes-name-over-32-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-delete-user-attributes-name-over-32-chars-rejected"
GROUP = "attribute-name-length-bound"
SERVICES = ["cognito-idp"]

_USER = "mary.major"
_NAME_32 = "custom:" + "a" * 25
_NAME_33 = "custom:" + "a" * 26
_NAME_CONSTRAINTS = (
    "[Member must have length less than or equal to 32, "
    "Member must have length greater than or equal to 1, "
    r"Member must satisfy regular expression pattern: [\p{L}\p{M}\p{S}\p{N}\p{P}]+]"
)


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _ignore_gone(undo, *gone_codes):
    """A cleanup that runs ``undo`` and tolerates only the listed not-found codes."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _attributes(idp, pool_id):
    found = idp.admin_get_user(UserPoolId=pool_id, Username=_USER)["UserAttributes"]
    return {a["Name"]: a["Value"] for a in found}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AdminDeleteUserAttributes refuses a list holding a 33-character attribute name and deletes
    nothing from it, while a later call naming only a real attribute removes that attribute.
    """
    assert len(_NAME_32) == 32 and len(_NAME_33) == 33, "attribute name fixtures have wrong sizes"
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-attrlen-"),
        UserPoolTier="LITE",
        Schema=[{"Name": "tier", "AttributeDataType": "String", "Mutable": True}],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _ignore_gone(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=_USER,
        MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "given_name", "Value": "Mary"},
            {"Name": "custom:tier", "Value": "gold"},
        ],
    )
    ctx.on_cleanup(
        _ignore_gone(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=_USER),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    before = _attributes(idp, pool_id)
    assert before.get("given_name") == "Mary" and before.get("custom:tier") == "gold", (
        f"the new user's attributes were {before!r}"
    )

    got = _refusal(
        lambda: idp.admin_delete_user_attributes(
            UserPoolId=pool_id, Username=_USER, UserAttributeNames=["given_name", _NAME_33]
        )
    )
    assert got == (
        "InvalidParameterException",
        f"1 validation error detected: Value '[given_name, {_NAME_33}]' at 'userAttributeNames' "
        f"failed to satisfy constraint: Member must satisfy constraint: {_NAME_CONSTRAINTS}",
    ), (
        f"a 33-character attribute name answered {got!r}"
    )
    kept = _attributes(idp, pool_id)
    assert kept.get("given_name") == "Mary", (
        f"the refused call still removed given_name: attributes are now {kept!r}"
    )

    got = _refusal(
        lambda: idp.admin_delete_user_attributes(
            UserPoolId=pool_id, Username=_USER, UserAttributeNames=["given_name", _NAME_32]
        )
    )
    assert got == (
        "InvalidParameterException",
        f"Invalid user attributes: Type for attribute {{{_NAME_32}}} could not be determined",
    ), (
        f"a 32-character unknown attribute name answered {got!r}"
    )

    idp.admin_delete_user_attributes(
        UserPoolId=pool_id, Username=_USER, UserAttributeNames=["given_name"]
    )
    after = _attributes(idp, pool_id)
    assert "given_name" not in after and after.get("custom:tier") == "gold", (
        f"deleting given_name alone left attributes {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

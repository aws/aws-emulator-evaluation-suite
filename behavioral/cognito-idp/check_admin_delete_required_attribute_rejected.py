"""admin-delete-required-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-delete-required-attribute-rejected"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A schema-required attribute cannot be deleted from a user: the delete is refused and the
    value stays, while an optional attribute of the same user deletes.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-req-del-"),
        UserPoolTier="LITE",
        AdminCreateUserConfig={"AllowAdminCreateUserOnly": True},
        Schema=[{"Name": "name", "AttributeDataType": "String", "Required": True,
                 "Mutable": True}],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))

    username = "richard.roe"
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "name", "Value": "Richard Roe"},
                        {"Name": "nickname", "Value": "rich"}],
    )
    ctx.on_cleanup(_teardown(
        lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
        "UserNotFoundException", "ResourceNotFoundException",
    ))

    refused = (
        "InvalidParameterException",
        "Invalid user attributes: name.formatted: The attribute name.formatted is required",
    )
    got = _refusal(lambda: idp.admin_delete_user_attributes(
        UserPoolId=pool_id, Username=username, UserAttributeNames=["name"],
    ))
    assert got == refused, f"deleting required attribute name: expected {refused!r}, got {got!r}"
    kept = _attrs(idp, pool_id, username)
    assert kept.get("name") == "Richard Roe", f"after the refused delete name is {kept.get('name')!r}"

    idp.admin_delete_user_attributes(UserPoolId=pool_id, Username=username,
                                     UserAttributeNames=["nickname"])
    final = _attrs(idp, pool_id, username)
    assert "nickname" not in final and final.get("name") == "Richard Roe", (
        f"after deleting the optional nickname the user holds {sorted(final)!r}; expected nickname "
        "gone and name 'Richard Roe' kept"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

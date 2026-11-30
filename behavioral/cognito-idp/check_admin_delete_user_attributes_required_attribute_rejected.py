"""admin-delete-user-attributes-required-attribute-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-delete-user-attributes-required-attribute-rejected"
GROUP = "user-attributes"
SERVICES = ["cognito-idp"]


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_pool(idp, pool_id):
    def undo() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _stored(idp, pool_id, user):
    """The user's attributes as AdminGetUser reports them, name to value."""
    got = idp.admin_get_user(UserPoolId=pool_id, Username=user)
    return {a["Name"]: a["Value"] for a in got["UserAttributes"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Deleting an attribute the pool schema marks required is refused and the value stays,
    while deleting an optional attribute of the same user in the same way removes it.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-reqattr"),
        UserPoolTier="LITE",
        Schema=[{
            "Name": "given_name",
            "AttributeDataType": "String",
            "Required": True,
            "Mutable": True,
        }],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))

    user = ctx.unique_name("sim2real-profile")
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=user,
        MessageAction="SUPPRESS",
        UserAttributes=[
            {"Name": "given_name", "Value": "Mary"},
            {"Name": "family_name", "Value": "Major"},
        ],
    )
    before = _stored(idp, pool_id, user)
    assert (before.get("given_name"), before.get("family_name")) == ("Mary", "Major"), (
        f"the created user holds {before!r}"
    )

    got = _refusal(lambda: idp.admin_delete_user_attributes(
        UserPoolId=pool_id, Username=user, UserAttributeNames=["given_name"]))
    assert got == ("InvalidParameterException", (
        "Invalid user attributes: name.givenName: The attribute name.givenName is required")), (
        f"deleting the required given_name was answered {got!r}"
    )
    after_refusal = _stored(idp, pool_id, user)
    assert after_refusal.get("given_name") == "Mary", (
        f"after the refused delete given_name is {after_refusal.get('given_name')!r}"
    )

    idp.admin_delete_user_attributes(
        UserPoolId=pool_id, Username=user, UserAttributeNames=["family_name"])
    after_delete = _stored(idp, pool_id, user)
    assert "family_name" not in after_delete, (
        f"the optional family_name survived its delete: {after_delete.get('family_name')!r}"
    )
    assert after_delete.get("given_name") == "Mary", (
        f"deleting family_name changed given_name to {after_delete.get('given_name')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

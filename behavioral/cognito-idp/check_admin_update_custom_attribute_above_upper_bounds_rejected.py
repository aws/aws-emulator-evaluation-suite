"""admin-update-custom-attribute-above-upper-bounds-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-update-custom-attribute-above-upper-bounds-rejected"
GROUP = "user-attributes"
SERVICES = ["cognito-idp"]

_CEILING = 100
_WIDTH = 5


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


def _custom(idp, pool_id, user):
    """The user's custom attributes as AdminGetUser reports them, name to value."""
    got = idp.admin_get_user(UserPoolId=pool_id, Username=user)
    return {a["Name"]: a["Value"] for a in got["UserAttributes"] if a["Name"].startswith("custom:")}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A custom number at its MaxValue and a custom string at its MaxLength are stored, and one past
    either bound is refused by AdminUpdateUserAttributes with the stored values left unchanged.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-attrceil"),
        UserPoolTier="LITE",
        Schema=[
            {"Name": "score", "AttributeDataType": "Number", "Mutable": True,
             "NumberAttributeConstraints": {"MinValue": "0", "MaxValue": str(_CEILING)}},
            {"Name": "badge", "AttributeDataType": "String", "Mutable": True,
             "StringAttributeConstraints": {"MinLength": "1", "MaxLength": str(_WIDTH)}},
        ],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))

    user = ctx.unique_name("sim2real-ranked")
    idp.admin_create_user(UserPoolId=pool_id, Username=user, MessageAction="SUPPRESS")

    at_limit = {"custom:score": str(_CEILING), "custom:badge": "q" * _WIDTH}
    idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=user,
        UserAttributes=[{"Name": k, "Value": v} for k, v in at_limit.items()],
    )
    stored = _custom(idp, pool_id, user)
    assert stored == at_limit, f"values at the bounds were stored as {stored!r}"

    got = _refusal(lambda: idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=user,
        UserAttributes=[{"Name": "custom:score", "Value": str(_CEILING + 1)}],
    ))
    assert got == ("InvalidParameterException",
                   f"user.custom:score: Number must be less than {_CEILING}\n"), (
        f"a number one above MaxValue was answered {got!r}"
    )

    got = _refusal(lambda: idp.admin_update_user_attributes(
        UserPoolId=pool_id, Username=user,
        UserAttributes=[{"Name": "custom:badge", "Value": "q" * (_WIDTH + 1)}],
    ))
    assert got == ("InvalidParameterException",
                   f"user.custom:badge: String must be no longer than {_WIDTH} characters\n"), (
        f"a string one longer than MaxLength was answered {got!r}"
    )

    after = _custom(idp, pool_id, user)
    assert after == at_limit, f"after the refused updates the stored values are {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""admin-delete-user-attributes-control-character-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "admin-delete-user-attributes-control-character-name-rejected"
GROUP = "attribute-validation"
SERVICES = ["cognito-idp"]

_ATTR = "custom:tier"
_BAD_ATTR = "custom:ti\x01er"
_SPACED_ATTR = "custom:ti er"
# The pattern the service enforces on each name: no control characters and no whitespace.
_NAME_PATTERN = r"[\p{L}\p{M}\p{S}\p{N}\p{P}]+"


def _guarded(undo, *gone: str):
    """Run ``undo``; only the listed not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; success is itself a failure."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"call was accepted but should have been refused: {out!r}")


def _attrs(idp, pool_id: str, username: str) -> dict:
    user = idp.admin_get_user(UserPoolId=pool_id, Username=username)
    return {a["Name"]: a["Value"] for a in user["UserAttributes"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An attribute name holding a control character or a space is refused before any attribute is
    touched, so the user's custom attribute survives; the same name without either deletes it.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-delattr-"),
        UserPoolTier="LITE",
        DeletionProtection="INACTIVE",
        Schema=[{"Name": "tier", "AttributeDataType": "String", "Mutable": True}],
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_guarded(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException"))

    username = ctx.unique_name("member-")
    idp.admin_create_user(
        UserPoolId=pool_id,
        Username=username,
        MessageAction="SUPPRESS",
        UserAttributes=[{"Name": _ATTR, "Value": "gold"}],
    )
    ctx.on_cleanup(
        _guarded(
            lambda: idp.admin_delete_user(UserPoolId=pool_id, Username=username),
            "UserNotFoundException",
            "ResourceNotFoundException",
        )
    )
    before = _attrs(idp, pool_id, username)
    assert before.get(_ATTR) == "gold", f"{_ATTR} after create was {before.get(_ATTR)!r}, expected 'gold'"

    for bad in (_BAD_ATTR, _SPACED_ATTR):
        got = _refusal(
            lambda b=bad: idp.admin_delete_user_attributes(
                UserPoolId=pool_id, Username=username, UserAttributeNames=[b]
            )
        )
        want = (
            "InvalidParameterException",
            f"1 validation error detected: Value '[{bad}]' at 'userAttributeNames' failed to satisfy "
            "constraint: Member must satisfy constraint: [Member must have length less than or equal "
            "to 32, Member must have length greater than or equal to 1, Member must satisfy regular "
            f"expression pattern: {_NAME_PATTERN}]",
        )
        assert got == want, f"attribute name {bad!r}: expected {want!r}, got {got!r}"

    kept = _attrs(idp, pool_id, username)
    assert kept.get(_ATTR) == "gold", (
        f"{_ATTR} after the refused delete was {kept.get(_ATTR)!r}, expected it to stay 'gold'"
    )

    idp.admin_delete_user_attributes(UserPoolId=pool_id, Username=username, UserAttributeNames=[_ATTR])
    after = _attrs(idp, pool_id, username)
    assert _ATTR not in after, f"{_ATTR} still present after a valid delete: {after.get(_ATTR)!r}"
    assert "sub" in after, f"the delete removed more than {_ATTR}; attributes left: {sorted(after)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

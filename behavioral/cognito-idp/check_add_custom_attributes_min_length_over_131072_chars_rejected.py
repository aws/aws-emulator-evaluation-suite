"""add-custom-attributes-min-length-over-131072-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-custom-attributes-min-length-over-131072-chars-rejected"
GROUP = "custom-attributes"
SERVICES = ["cognito-idp"]

_BOUND = 131072


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _guarded(undo, *gone: str):
    """Cleanup that treats only the named not-found codes as already deleted."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _custom_schema(idp, pool_id: str) -> dict:
    pool = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    return {a["Name"]: a for a in pool["SchemaAttributes"] if a["Name"].startswith("custom:")}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A custom string attribute whose MinLength string is longer than 131072 characters is
    refused and never joins the schema, while a short MinLength on a sibling attribute is stored.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-minlen-"),
        UserPoolTier="ESSENTIALS",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _guarded(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )

    idp.add_custom_attributes(
        UserPoolId=pool_id,
        CustomAttributes=[
            {
                "Name": "badge",
                "AttributeDataType": "String",
                "Mutable": True,
                "StringAttributeConstraints": {"MinLength": "3", "MaxLength": "12"},
            }
        ],
    )
    stored = _custom_schema(idp, pool_id)
    assert "custom:badge" in stored, f"accepted attribute missing from schema: {sorted(stored)!r}"
    limits = stored["custom:badge"].get("StringAttributeConstraints")
    assert limits == {"MinLength": "3", "MaxLength": "12"}, (
        f"stored constraints were {limits!r}, expected MinLength '3' and MaxLength '12'"
    )

    oversized = "1" * (_BOUND + 1)
    code, message = _refusal(
        lambda: idp.add_custom_attributes(
            UserPoolId=pool_id,
            CustomAttributes=[
                {
                    "Name": "roomcode",
                    "AttributeDataType": "String",
                    "Mutable": True,
                    "StringAttributeConstraints": {"MinLength": oversized},
                }
            ],
        )
    )
    expected = (
        f"1 validation error detected: Value '{oversized}' at "
        "'customAttributes.1.member.stringAttributeConstraints.minLength' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_BOUND}"
    )
    assert (code, message) == ("InvalidParameterException", expected), (
        f"a {len(oversized)}-character MinLength gave {code!r} with a "
        f"{len(message)}-character message starting {message[:160]!r}"
    )

    after = _custom_schema(idp, pool_id)
    assert set(after) == {"custom:badge"}, (
        f"custom attributes after the refusal were {sorted(after)!r}, expected only custom:badge"
    )

    # The refused name is still free: the same attribute with a short MinLength is accepted.
    idp.add_custom_attributes(
        UserPoolId=pool_id,
        CustomAttributes=[
            {
                "Name": "roomcode",
                "AttributeDataType": "String",
                "Mutable": True,
                "StringAttributeConstraints": {"MinLength": "1"},
            }
        ],
    )
    final = _custom_schema(idp, pool_id)
    assert set(final) == {"custom:badge", "custom:roomcode"}, (
        f"custom attributes after the legal retry were {sorted(final)!r}"
    )
    room = final["custom:roomcode"].get("StringAttributeConstraints", {})
    assert room.get("MinLength") == "1", f"custom:roomcode MinLength was {room!r}, expected '1'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

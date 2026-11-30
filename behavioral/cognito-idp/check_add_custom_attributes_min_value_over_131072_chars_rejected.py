"""add-custom-attributes-min-value-over-131072-chars-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "add-custom-attributes-min-value-over-131072-chars-rejected"
GROUP = "schema"
SERVICES = ["cognito-idp"]


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the response."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_pool(idp, pool_id: str):
    def run_undo() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _schema(idp, pool_id: str) -> dict:
    pool = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    return {a["Name"]: a for a in pool["SchemaAttributes"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A number custom attribute with a short MinValue is added and read back, while a MinValue
    longer than 131072 characters is refused and leaves the schema without that attribute.
    """
    idp = ctx.client("cognito-idp")
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-minval-"),
        UserPoolTier="LITE",
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(_drop_pool(idp, pool_id))

    idp.add_custom_attributes(UserPoolId=pool_id, CustomAttributes=[{
        "Name": "seats", "AttributeDataType": "Number", "Mutable": True,
        "NumberAttributeConstraints": {"MinValue": "0", "MaxValue": "500"},
    }])
    schema = _schema(idp, pool_id)
    assert "custom:seats" in schema, f"the legal attribute is missing from {sorted(schema)!r}"
    bounds = schema["custom:seats"]["NumberAttributeConstraints"]
    assert (bounds["MinValue"], bounds["MaxValue"]) == ("0", "500"), (
        f"custom:seats reads back with bounds {bounds!r}"
    )

    too_long = "1" * 131073
    got = _refusal(lambda: idp.add_custom_attributes(UserPoolId=pool_id, CustomAttributes=[{
        "Name": "quota", "AttributeDataType": "Number", "Mutable": True,
        "NumberAttributeConstraints": {"MinValue": too_long, "MaxValue": "500"},
    }]))
    assert got == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{too_long}' at "
        "'customAttributes.1.member.numberAttributeConstraints.minValue' failed to satisfy "
        "constraint: Member must have length less than or equal to 131072",
    ), f"a 131073-character MinValue was refused as {got[0]!r}, message ending {got[1][-200:]!r}"

    after = _schema(idp, pool_id)
    assert "custom:quota" not in after, "the refused attribute appeared in the schema"
    assert "custom:seats" in after, f"the legal attribute vanished: {sorted(after)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

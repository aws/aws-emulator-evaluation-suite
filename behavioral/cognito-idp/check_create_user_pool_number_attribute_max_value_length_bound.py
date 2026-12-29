"""create-user-pool-number-attribute-max-value-length-bound."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-user-pool-number-attribute-max-value-length-bound'
GROUP = 'validation'
SERVICES = ['cognito-idp']

_LIMIT = 131072
_ATTR = "tally"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the pool's not-found code means it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _schema(max_value: str) -> list:
    return [{
        "Name": _ATTR,
        "AttributeDataType": "Number",
        "Mutable": True,
        "NumberAttributeConstraints": {"MinValue": "0", "MaxValue": max_value},
    }]


def _create(ctx, idp, name: str, max_value: str) -> str:
    pool_id = idp.create_user_pool(PoolName=name, Schema=_schema(max_value))["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    return pool_id


def _refused(ctx, idp, name: str, max_value: str) -> tuple[str, str]:
    """(code, message) of a refused create; a pool created anyway is deleted, then reported."""
    try:
        pool_id = _create(ctx, idp, name, max_value)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"CreateUserPool accepted a {len(max_value)}-character MaxValue: {pool_id!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateUserPool takes a 131072-character number attribute MaxValue and stores it as the number
    without its leading zeros; one character more is refused with an error naming the length bound.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_NumberAttributeConstraintsType.html
    """
    idp = ctx.client("cognito-idp")

    at_limit = "0" * (_LIMIT - 1) + "9"
    pool_id = _create(ctx, idp, ctx.unique_name("sim2real-behav-numlen-"), at_limit)
    attrs = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["SchemaAttributes"]
    custom = [a for a in attrs if a["Name"] == f"custom:{_ATTR}"]
    assert len(custom) == 1, f"custom:{_ATTR} appears {len(custom)} times in the schema"
    stored = custom[0]["NumberAttributeConstraints"]
    assert stored["MinValue"] == "0", f"MinValue read back as {stored['MinValue']!r}"
    # The stored bound is the number itself, without the leading zeros that padded it.
    assert stored["MaxValue"] == "9", (
        f"MaxValue read back as {len(stored['MaxValue'])} characters ending {stored['MaxValue'][-8:]!r}"
    )

    over = "0" + at_limit
    refused_name = ctx.unique_name("sim2real-behav-numlen-over-")
    got = _refused(ctx, idp, refused_name, over)
    assert got == (
        "InvalidParameterException",
        f"1 validation error detected: Value '{over}' at 'schema.1.member.numberAttributeConstraints"
        f".maxValue' failed to satisfy constraint: Member must have length less than or equal to "
        f"{_LIMIT}",
    ), f"a {len(over)}-character MaxValue gave code {got[0]!r} and a {len(got[1])}-character message"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

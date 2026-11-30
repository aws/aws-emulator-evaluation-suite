"""create-user-pool-schema-min-length-past-131072-chars-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-user-pool-schema-min-length-past-131072-chars-rejected'
GROUP = 'schema-bounds'
SERVICES = ['cognito-idp']


def _drop_pool(idp, pool_id: str):
    def undo() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


def _schema(min_length: str) -> list[dict]:
    return [{"Name": "dept", "AttributeDataType": "String", "Mutable": True,
             "StringAttributeConstraints": {"MinLength": min_length, "MaxLength": "64"}}]


def _create_or_refusal(ctx, idp, name: str, min_length: str):
    """The created pool, or the (code, message) its CreateUserPool was refused with."""
    try:
        made = idp.create_user_pool(PoolName=name, UserPoolTier="LITE",
                                    UserPoolTags={"sim2real": "schema-bounds"},
                                    Schema=_schema(min_length))["UserPool"]
    except ClientError as err:
        return None, (err.response["Error"]["Code"], err.response["Error"]["Message"])
    ctx.on_cleanup(_drop_pool(idp, made["Id"]))
    return made, None


def _pool_names(idp) -> set[str]:
    names: set[str] = set()
    for page in idp.get_paginator("list_user_pools").paginate(MaxResults=60):
        names.update(p["Name"] for p in page["UserPools"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A custom string attribute's MinLength may be written in up to 131072 characters and is
    stored as its number; 131073 characters, or an empty MinLength, refuses CreateUserPool.
    """
    # The SDK's own bounds check is off so the over-long value reaches the service.
    idp = ctx.client("cognito-idp", config=Config(parameter_validation=False))

    longest = "0" * 131071 + "1"
    kept_name = ctx.unique_name("sim2real-cup-minlen-ok-")
    kept, refusal = _create_or_refusal(ctx, idp, kept_name, longest)
    assert refusal is None, f"a 131072-character MinLength was refused with {refusal!r}"
    described = idp.describe_user_pool(UserPoolId=kept["Id"])["UserPool"]["SchemaAttributes"]
    dept = [a for a in described if a["Name"] == "custom:dept"]
    assert len(dept) == 1, f"DescribeUserPool listed {len(dept)} custom:dept attributes"
    limits = dept[0]["StringAttributeConstraints"]
    assert limits == {"MinLength": "1", "MaxLength": "64"}, (
        f"the zero-padded MinLength was stored as {limits!r}, expected the number 1"
    )

    over = "0" * 131072 + "1"
    over_name = ctx.unique_name("sim2real-cup-minlen-long-")
    made, refusal = _create_or_refusal(ctx, idp, over_name, over)
    assert made is None, "a 131073-character MinLength was accepted and created a pool"
    expected = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{over}' at "
        "'schema.1.member.stringAttributeConstraints.minLength' failed to satisfy constraint: "
        "Member must have length less than or equal to 131072",
    )
    assert refusal == expected, (
        f"a 131073-character MinLength was refused with {refusal[0]!r}, "
        f"message tail {refusal[1][-170:]!r}"
    )

    empty_name = ctx.unique_name("sim2real-cup-minlen-empty-")
    made, refusal = _create_or_refusal(ctx, idp, empty_name, "")
    assert made is None, "an empty MinLength was accepted and created a pool"
    assert refusal == ("InvalidParameterException",
                       "Invalid StringAttributeConstraintsType for schema attribute custom:dept"), (
        f"an empty MinLength was refused with {refusal!r}"
    )

    # A listing may trail the create; poll until the kept pool shows, then read the refused names.
    for _ in range(10):
        names = _pool_names(idp)
        if kept_name in names:
            break
        time.sleep(2)
    assert kept_name in names, "the pool with an in-bound MinLength is missing from the list"
    leaked = sorted({over_name, empty_name} & names)
    assert leaked == [], f"{len(leaked)} refused CreateUserPool call(s) still left a pool"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

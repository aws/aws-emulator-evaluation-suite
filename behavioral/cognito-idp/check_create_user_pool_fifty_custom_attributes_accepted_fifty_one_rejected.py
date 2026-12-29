"""create-user-pool-fifty-custom-attributes-accepted-fifty-one-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-user-pool-fifty-custom-attributes-accepted-fifty-one-rejected"
GROUP = "custom-attribute-limits"
SERVICES = ["cognito-idp"]

_LIMIT = 50


def _flags(count: int) -> list[dict]:
    return [
        {"Name": f"flag{i:02d}", "AttributeDataType": "Boolean", "Mutable": True}
        for i in range(1, count + 1)
    ]


def _echo(entries: list[dict]) -> str:
    """The service's rendering of a schema list inside its validation message."""
    rendered = ", ".join(
        f"SchemaAttributeType(name={e['Name']}, attributeDataType={e['AttributeDataType']}, "
        "developerOnlyAttribute=null, mutable=true, required=null, "
        "numberAttributeConstraints=null, stringAttributeConstraints=null)"
        for e in entries
    )
    return f"[{rendered}]"


def _drop_pool(idp, pool_id: str):
    def undo() -> None:
        try:
            idp.delete_user_pool(UserPoolId=pool_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _pool_names(idp) -> set[str]:
    names = set()
    for page in idp.get_paginator("list_user_pools").paginate(MaxResults=60):
        names.update(p["Name"] for p in page["UserPools"])
    return names


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateUserPool takes at most 50 custom attributes in its schema: 50 are created and described,
    and 51 are refused with the list-length validation error, creating no pool.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/quotas.html
    """
    idp = ctx.client("cognito-idp")
    refused_name = ctx.unique_name("sim2real-behav-cup51-")
    over = _flags(_LIMIT + 1)
    try:
        made = idp.create_user_pool(PoolName=refused_name, Schema=over, UserPoolTags={"sim2real": CHECK})
    except ClientError as exc:
        got = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        ctx.on_cleanup(_drop_pool(idp, made["UserPool"]["Id"]))
        raise AssertionError("a pool with 51 custom attributes in its schema was created")
    want = (
        "InvalidParameterException",
        f"1 validation error detected: Value '{_echo(over)}' at 'schema' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_LIMIT}",
    )
    assert got[0] == want[0], f"51 schema attributes answered code {got[0]!r}"
    assert got[1] == want[1], f"51 schema attributes answered message ...{got[1][-160:]!r}"
    assert refused_name not in _pool_names(idp), "the refused pool is listed"

    created = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-behav-cup50-"),
        Schema=_flags(_LIMIT),
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    ctx.on_cleanup(_drop_pool(idp, created["Id"]))

    schema = idp.describe_user_pool(UserPoolId=created["Id"])["UserPool"]["SchemaAttributes"]
    custom = {a["Name"]: a for a in schema if a["Name"].startswith("custom:")}
    assert sorted(custom) == [f"custom:flag{i:02d}" for i in range(1, _LIMIT + 1)], (
        f"the 50-attribute pool describes {len(custom)} custom attributes: {sorted(custom)!r}"
    )
    kinds = {(a["AttributeDataType"], a["Mutable"]) for a in custom.values()}
    assert kinds == {("Boolean", True)}, f"custom attributes were stored as {kinds!r}"
    assert "custom:flag51" not in custom, "an attribute past the sent schema appeared"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

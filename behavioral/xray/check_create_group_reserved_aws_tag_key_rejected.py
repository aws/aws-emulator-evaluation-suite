"""create-group-reserved-aws-tag-key-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-group-reserved-aws-tag-key-rejected"
GROUP = "groups"
SERVICES = ["xray"]


def _delete_group(xr, name: str) -> None:
    xr.delete_group(GroupName=name)


def _refusal(ctx, xr, name: str, call) -> tuple:
    """(code, message) of a refused CreateGroup; an accepted one is cleaned up and raises."""
    try:
        made = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    ctx.on_cleanup(lambda: _delete_group(xr, name))
    raise AssertionError(f"CreateGroup with an aws: tag key was accepted: {made!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateGroup refuses a tag key with the reserved aws: prefix and creates no group, while the
    same group with a non-reserved key beside it is created carrying both tags.

    Reference: https://docs.aws.amazon.com/xray/latest/api/API_CreateGroup.html
    """
    xr = ctx.client("xray")
    name = ctx.unique_name("sim2real-xg-")
    owned = {"Key": "sim2real", "Value": CHECK}
    expression = 'service("checkout")'

    code, message = _refusal(ctx, xr, name, lambda: xr.create_group(
        GroupName=name, FilterExpression=expression,
        Tags=[owned, {"Key": "aws:team", "Value": "payments"}],
    ))
    assert (code, message) == (
        "InvalidRequestException", "Caller is an end user and not allowed to mutate system tags"
    ), (
        f"an aws: tag key must be refused with its reason, got {(code, message)!r}"
    )

    missing = _refusal_get(xr, name)
    assert missing == ("InvalidRequestException", "Group not found"), (
        f"the refused CreateGroup must leave no group behind, GetGroup gave {missing!r}"
    )

    created = xr.create_group(
        GroupName=name, FilterExpression=expression,
        Tags=[owned, {"Key": "awsteam:owner", "Value": "payments"}],
    )["Group"]
    ctx.on_cleanup(lambda: _delete_group(xr, name))
    assert created["GroupName"] == name, f"created group name was {created['GroupName']!r}"

    read = xr.get_group(GroupName=name)["Group"]
    assert read["FilterExpression"] == expression, (
        f"GetGroup filter expression was {read['FilterExpression']!r}, expected {expression!r}"
    )
    listed = {}
    for page in xr.get_paginator("list_tags_for_resource").paginate(ResourceARN=read["GroupARN"]):
        for t in page["Tags"]:
            listed[t["Key"]] = t["Value"]
    assert listed == {"sim2real": CHECK, "awsteam:owner": "payments"}, (
        f"the group must carry exactly its two tags, ListTagsForResource gave {listed!r}"
    )


def _refusal_get(xr, name: str) -> tuple:
    try:
        found = xr.get_group(GroupName=name)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"GetGroup found a group the refused create should not have made: {found!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

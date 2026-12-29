"""ip-group-tags-surface-in-get-resources-and-untag-withdraws-them."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ip-group-tags-surface-in-get-resources-and-untag-withdraws-them"
GROUP = "tagging"
SERVICES = ["resourcegroupstaggingapi", "workspaces"]

_TYPE_FILTER = "workspaces:workspaceipgroup"


def _teardown(undo, *gone_codes: str):
    """Wrap ``undo`` so a delete that fails raises, unless AWS says the thing is already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _wait_s(ctx, ceiling: float) -> float:
    """``ceiling`` seconds, or less when the runner's budget is nearly spent."""
    left = ctx.time_left()
    return ceiling if left is None else max(5.0, min(ceiling, left - 30.0))


def _tagged_arns(rgt, key: str, value: str) -> dict:
    """ARN -> tag map of every IP access control group carrying ``key=value``, all pages read."""
    found: dict = {}
    for page in rgt.get_paginator("get_resources").paginate(
        TagFilters=[{"Key": key, "Values": [value]}], ResourceTypeFilters=[_TYPE_FILTER]
    ):
        for item in page["ResourceTagMappingList"]:
            found[item["ResourceARN"]] = {t["Key"]: t["Value"] for t in item["Tags"]}
    return found


def _until(ctx, read, done, what: str, ceiling: float = 180.0):
    """Re-read until ``done(answer)`` holds; raise quoting the last answer at the deadline."""
    deadline = time.monotonic() + _wait_s(ctx, ceiling)
    while True:
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read was {answer!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Tags set on a WorkSpaces IP access control group are found by the Tagging API under the
    group's ARN, a removed tag stops matching while the kept one still does, and a deleted group
    can no longer be tagged.
    """
    ws = ctx.client("workspaces")
    rgt = ctx.client("resourcegroupstaggingapi")
    sts = ctx.client("sts")

    name = ctx.unique_name("sim2real-xsvc-ipg-")
    owner_key, owner_val = "sim2real", name
    cost_key, cost_val = "sim2real-cost-centre", ctx.unique_name("cc-")

    gid = ws.create_ip_group(
        GroupName=name,
        GroupDesc="sim2real tagging lookup",
        UserRules=[{"ipRule": "198.51.100.0/24", "ruleDesc": "documentation range"}],
        Tags=[{"Key": owner_key, "Value": owner_val}, {"Key": cost_key, "Value": cost_val}],
    )["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=gid: ws.delete_ip_group(GroupId=g), "ResourceNotFoundException"))

    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    want_arn = f"arn:{partition}:workspaces:{ctx.region}:{ctx.account}:workspaceipgroup/{gid}"
    both = {owner_key: owner_val, cost_key: cost_val}

    seen = _until(
        ctx,
        lambda: _tagged_arns(rgt, cost_key, cost_val),
        lambda got: want_arn in got,
        f"GetResources by {cost_key} never listed the group's ARN",
    )
    assert list(seen) == [want_arn], f"the cost-centre tag matched {sorted(seen)!r}, not only the group"
    assert seen[want_arn] == both, f"GetResources reported tags {seen[want_arn]!r}, expected {both!r}"

    ws.delete_tags(ResourceId=gid, TagKeys=[cost_key])
    _until(
        ctx,
        lambda: {t["Key"]: t["Value"] for t in ws.describe_tags(ResourceId=gid)["TagList"]},
        lambda got: got == {owner_key: owner_val},
        f"DescribeTags after removing {cost_key} did not settle on the kept tag",
        ceiling=60.0,
    )

    _until(
        ctx,
        lambda: _tagged_arns(rgt, cost_key, cost_val),
        lambda got: want_arn not in got,
        f"GetResources by the removed {cost_key} still listed the group",
    )
    kept = _until(
        ctx,
        lambda: _tagged_arns(rgt, owner_key, owner_val),
        lambda got: got.get(want_arn) == {owner_key: owner_val},
        "GetResources by the kept tag did not converge on the one remaining tag",
    )
    assert list(kept) == [want_arn], f"the kept tag matched {sorted(kept)!r}, not only the group"

    ws.delete_ip_group(GroupId=gid)
    _until(
        ctx,
        lambda: [g for g in ws.describe_ip_groups(GroupIds=[gid])["Result"] if g["groupId"] == gid],
        lambda got: got == [],
        "DescribeIpGroups still returned the deleted group",
        ceiling=60.0,
    )
    try:
        ws.create_tags(ResourceId=gid, Tags=[{"Key": cost_key, "Value": cost_val}])
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
    else:
        raise AssertionError("CreateTags on the deleted group was accepted")
    assert got == ("ResourceNotFoundException", "The specified Ip Group could not be found."), (
        f"CreateTags on the deleted group answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

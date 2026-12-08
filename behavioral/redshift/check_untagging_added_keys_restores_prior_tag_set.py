"""untagging-added-keys-restores-prior-tag-set."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untagging-added-keys-restores-prior-tag-set"
GROUP = "tagging"
SERVICES = ["redshift"]

_ADDED = {"cost-centre": "cc-7731", "tier": "bronze"}


def _gone_ok(delete, *gone_codes):
    """A cleanup that runs ``delete()`` and tolerates only the resource's own not-found codes."""

    def _run() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _tag_map(rs, arn):
    pages = rs.get_paginator("describe_tags").paginate(ResourceName=arn)
    return {t["Tag"]["Key"]: t["Tag"]["Value"] for page in pages for t in page["TaggedResources"]}


def _until_tags(rs, arn, want, budget_s=60.0):
    """Poll DescribeTags on ``arn`` until it lists exactly ``want``; raise with the last read."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _tag_map(rs, arn)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"DescribeTags settled on {seen!r}, expected {want!r}")
        time.sleep(1.0)


def _arns_with_key(rs, key):
    pages = rs.get_paginator("describe_tags").paginate(ResourceType="ParameterGroup", TagKeys=[key])
    return {t["ResourceName"] for page in pages for t in page["TaggedResources"]}


def _until_listed(rs, key, arn, listed, budget_s=60.0):
    """Poll a ``key``-filtered DescribeTags until ``arn`` is in it (``listed``) or out of it."""
    deadline = time.monotonic() + budget_s
    while (arn in _arns_with_key(rs, key)) != listed:
        if time.monotonic() > deadline:
            state = "absent from" if listed else "still in"
            raise AssertionError(f"the group is {state} the DescribeTags listing filtered on {key!r}")
        time.sleep(1.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateTags then DeleteTags of the same new keys leaves a resource with exactly the tags it had
    before, its create-time tags intact, and a tag-key filtered DescribeTags no longer finds it.
    """
    rs = ctx.client("redshift")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    group = ctx.unique_name("sim2real-tagrestore-pg-")
    initial = {"sim2real": CHECK, "owner": "analytics"}
    made = rs.create_cluster_parameter_group(
        ParameterGroupName=group,
        ParameterGroupFamily="redshift-1.0",
        Description="tag restore subject",
        Tags=[{"Key": k, "Value": v} for k, v in initial.items()],
    )["ClusterParameterGroup"]
    ctx.on_cleanup(_gone_ok(
        lambda: rs.delete_cluster_parameter_group(ParameterGroupName=group),
        "ClusterParameterGroupNotFound",
    ))
    assert made["ParameterGroupName"] == group, f"create echoed group {made['ParameterGroupName']!r}"
    arn = f"arn:{partition}:redshift:{ctx.region}:{ctx.account}:parametergroup:{group}"

    before = _until_tags(rs, arn, initial)

    rs.create_tags(ResourceName=arn, Tags=[{"Key": k, "Value": v} for k, v in _ADDED.items()])
    _until_tags(rs, arn, {**before, **_ADDED})
    _until_listed(rs, "tier", arn, True)

    rs.delete_tags(ResourceName=arn, TagKeys=sorted(_ADDED))
    after = _until_tags(rs, arn, before)
    assert after == initial, f"after untagging, the tag set is {after!r}, not the create-time {initial!r}"

    described = rs.describe_cluster_parameter_groups(ParameterGroupName=group)["ParameterGroups"]
    on_group = {t["Key"]: t["Value"] for t in described[0].get("Tags", [])}
    assert on_group == initial, (
        f"DescribeClusterParameterGroups shows tags {on_group!r}, expected the restored {initial!r}"
    )
    _until_listed(rs, "tier", arn, False)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""tag-resources-on-a-missing-parameter-group-rejected-beside-one-that-lands."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tag-resources-on-a-missing-parameter-group-rejected-beside-one-that-lands"
GROUP = "tagging"
SERVICES = ["redshift", "resourcegroupstaggingapi"]

_FAMILY = "redshift-2.0"


def _cap(ctx, wanted):
    """A wait bound no longer than the runner allows, never under 5 s."""
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 30.0))


def _wait_for(ctx, probe, accept, *, budget_s, label):
    """Read probe() until accept(result) holds; pauses back off from 1 s to 8 s."""
    stop = time.monotonic() + _cap(ctx, budget_s)
    pause = 1.0
    while True:
        result = probe()
        if accept(result):
            return result
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: condition not met in time; last read {result!r}")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _redshift_tags(rs, arn):
    """The tags Redshift itself reports for one resource ARN, as a dict."""
    rows = rs.describe_tags(ResourceName=arn)["TaggedResources"]
    return {r["Tag"]["Key"]: r["Tag"]["Value"] for r in rows}


def _tagged_arns(tagging, key, value):
    """Every Redshift parameter group ARN the tagging API lists under key=value, across pages."""
    found = []
    for page in tagging.get_paginator("get_resources").paginate(
        TagFilters=[{"Key": key, "Values": [value]}],
        ResourceTypeFilters=["redshift:parametergroup"],
    ):
        found.extend(m["ResourceARN"] for m in page["ResourceTagMappingList"])
    return found


def _drop_parameter_group(rs, name):
    """Delete the parameter group; one that does not exist is already gone."""
    try:
        rs.delete_cluster_parameter_group(ParameterGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ClusterParameterGroupNotFound":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """TagResources naming an existing and a missing Redshift parameter group tags the existing one
    and reports the missing one in FailedResourcesMap with Redshift's not-found fault.
    """
    rs = ctx.client("redshift")
    tagging = ctx.client("resourcegroupstaggingapi")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    present = ctx.unique_name("sim2real-xsvc-tagpg-").lower()
    rs.create_cluster_parameter_group(
        ParameterGroupName=present,
        ParameterGroupFamily=_FAMILY,
        Description="sim2real tagging target",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda n=present: _drop_parameter_group(rs, n))
    absent = f"{present}-never"
    # Registered before the request, so a group the request wrongly made is still removed.
    ctx.on_cleanup(lambda n=absent: _drop_parameter_group(rs, n))

    prefix = f"arn:{partition}:redshift:{ctx.region}:{ctx.account}:parametergroup:"
    present_arn, absent_arn = prefix + present, prefix + absent
    tag_key, tag_value = "sim2real-batch", present

    answer = tagging.tag_resources(ResourceARNList=[present_arn, absent_arn], Tags={tag_key: tag_value})
    failed = answer.get("FailedResourcesMap", {})
    assert sorted(failed) == [absent_arn], (
        f"FailedResourcesMap holds {len(failed)} entr(ies); the missing group listed: {absent_arn in failed}"
    )
    entry = failed[absent_arn]
    assert entry.get("StatusCode") == 404, f"the missing group's StatusCode is {entry.get('StatusCode')!r}"
    assert entry.get("ErrorCode") == "ResourceNotFoundFault", (
        f"the missing group's ErrorCode is {entry.get('ErrorCode')!r}"
    )
    assert entry.get("ErrorMessage") == f"parametergroup ({absent}) was not found.", (
        f"the missing group's ErrorMessage is {entry.get('ErrorMessage')!r}"
    )

    groups = _wait_for(
        ctx,
        lambda: [
            g["ParameterGroupName"]
            for page in rs.get_paginator("describe_cluster_parameter_groups").paginate()
            for g in page["ParameterGroups"]
        ],
        lambda names: present in names,
        budget_s=60.0,
        label="the existing group in DescribeClusterParameterGroups",
    )
    assert present in groups and absent not in groups, (
        f"after the request: existing group listed {present in groups}, missing group listed {absent in groups}"
    )

    own = _wait_for(
        ctx,
        lambda: _redshift_tags(rs, present_arn),
        lambda t: t.get(tag_key) == tag_value,
        budget_s=60.0,
        label="the tag on the existing group as Redshift reports it",
    )
    assert own == {"sim2real": CHECK, tag_key: tag_value}, f"Redshift reports the existing group's tags as {own!r}"

    listed = _wait_for(
        ctx,
        lambda: _tagged_arns(tagging, tag_key, tag_value),
        lambda arns: present_arn in arns,
        budget_s=180.0,
        label="the existing group under the new tag in GetResources",
    )
    assert listed == [present_arn], f"GetResources lists {len(listed)} ARN(s) under the tag, expected only the existing group"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)

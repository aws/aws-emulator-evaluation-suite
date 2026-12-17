"""list-deployments-by-target-returns-latest-revision-with-status."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-deployments-by-target-returns-latest-revision-with-status"
GROUP = "deployment-listing"
SERVICES = ["greengrassv2"]

_TAG = {"sim2real": "list-deployments-by-target"}
_DEPLOYMENT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _entries_for(gg, target_arn: str) -> list:
    """Every ListDeployments entry for one target with the default history filter."""
    out = []
    for page in gg.get_paginator("list_deployments").paginate(targetArn=target_arn):
        out.extend(page["deployments"])
    return out


def _wait_for(read, done, what: str, budget_s: float):
    """Re-read until ``done`` holds for the answer; raise naming the last answer otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {got!r}")
        time.sleep(2)


def _retire_deployment(gg, deployment_id: str) -> None:
    """Cancel the deployment while it is ACTIVE, then delete it; a failed delete raises."""
    try:
        status = gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status == "ACTIVE":
        gg.cancel_deployment(deploymentId=deployment_id)
        _wait_for(lambda: gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"],
                  lambda s: s != "ACTIVE", "deployment leaving ACTIVE", 60)
    try:
        gg.delete_deployment(deploymentId=deployment_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_group(iot, name: str) -> None:
    try:
        iot.delete_thing_group(thingGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListDeployments by target is empty before any deployment, then holds exactly the latest
    revision with its status: a revision replaces its predecessor and a cancel shows as CANCELED.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/check-deployment-status.html
    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/create-deployments.html
    """
    gg = ctx.client("greengrassv2")
    iot = ctx.client("iot")
    left = ctx.time_left()
    left = 240.0 if left is None else left
    budget = max(20.0, min(90.0, left / 6))

    group = ctx.unique_name("sim2real-ggv2-latest-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": "list-deployments-by-target"}]
    )["thingGroupArn"]
    ctx.on_cleanup(lambda: _drop_group(iot, group))
    assert re.fullmatch(
        rf"arn:[^:]+:iot:{re.escape(ctx.region)}:{ctx.account}:thinggroup/{re.escape(group)}",
        group_arn,
    ), f"CreateThingGroup returned an ARN of unexpected form: {group_arn!r}"

    before = _entries_for(gg, group_arn)
    assert before == [], f"a target with no deployment listed {len(before)} entr(ies): {before!r}"

    first_name = ctx.unique_name("sim2real-ggv2-rev-")
    first = gg.create_deployment(targetArn=group_arn, deploymentName=first_name, tags=_TAG)
    first_id = first["deploymentId"]
    ctx.on_cleanup(lambda d=first_id: _retire_deployment(gg, d))
    assert isinstance(first_id, str) and _DEPLOYMENT_ID.fullmatch(first_id), (
        f"the first CreateDeployment returned a deploymentId that is not a lowercase UUID "
        f"({first_id!r:.40})"
    )

    listed = _wait_for(lambda: _entries_for(gg, group_arn),
                       lambda e: any(x["deploymentId"] == first_id for x in e),
                       "first deployment listed for its target", budget)
    assert len(listed) == 1, f"expected one entry for the target, got {len(listed)}: {listed!r}"
    entry = listed[0]
    got = (entry["deploymentId"] == first_id, entry["targetArn"], entry["deploymentName"],
           entry["revisionId"], entry["deploymentStatus"], entry["isLatestForTarget"])
    assert got == (True, group_arn, first_name, "1", "ACTIVE", True), (
        f"first entry (id matches, target, name, revision, status, latest) read {got!r}"
    )

    second_name = ctx.unique_name("sim2real-ggv2-rev-")
    second = gg.create_deployment(targetArn=group_arn, deploymentName=second_name, tags=_TAG)
    second_id = second["deploymentId"]
    ctx.on_cleanup(lambda d=second_id: _retire_deployment(gg, d))
    assert isinstance(second_id, str) and _DEPLOYMENT_ID.fullmatch(second_id), (
        f"the second CreateDeployment returned a deploymentId that is not a lowercase UUID "
        f"({second_id!r:.40})"
    )
    assert second_id != first_id, "a second CreateDeployment returned the first deployment's id"

    listed = _wait_for(lambda: _entries_for(gg, group_arn),
                       lambda e: [x["deploymentId"] for x in e] == [second_id],
                       "only the new revision listed for its target", budget)
    entry = listed[0]
    got = (entry["deploymentName"], entry["revisionId"], entry["deploymentStatus"],
           entry["isLatestForTarget"])
    assert got == (second_name, "2", "ACTIVE", True), (
        f"revised entry (name, revision, status, latest) read {got!r}"
    )

    gg.cancel_deployment(deploymentId=second_id)
    listed = _wait_for(lambda: _entries_for(gg, group_arn),
                       lambda e: len(e) == 1 and e[0]["deploymentStatus"] != "ACTIVE",
                       "the listed revision leaving ACTIVE after cancel", budget)
    entry = listed[0]
    got = (entry["deploymentId"] == second_id, entry["deploymentStatus"], entry["isLatestForTarget"])
    assert got == (True, "CANCELED", True), (
        f"after cancel the listed entry (is the second, status, latest) read {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

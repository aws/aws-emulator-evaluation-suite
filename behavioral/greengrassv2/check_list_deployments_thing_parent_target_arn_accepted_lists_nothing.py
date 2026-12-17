"""list-deployments-thing-parent-target-arn-accepted-lists-nothing."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-deployments-thing-parent-target-arn-accepted-lists-nothing"
GROUP = "deployment-listing"
SERVICES = ["greengrassv2"]

_LABEL = {"sim2real": "thing-parent-filter"}
_DEPLOYMENT_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _children_of(gg, parent_arn: str) -> list:
    """(deploymentId, targetArn) of each deployment listed under ``parent_arn``."""
    rows = []
    for page in gg.get_paginator("list_deployments").paginate(parentTargetArn=parent_arn):
        rows.extend((d["deploymentId"], d["targetArn"]) for d in page["deployments"])
    return rows


def _gone_unless(undo, code: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return run_undo


def _deployment_id(answer: dict, what: str) -> str:
    """The deploymentId of a CreateDeployment answer, asserted to be a lowercase UUID."""
    dep_id = answer["deploymentId"]
    assert isinstance(dep_id, str) and _DEPLOYMENT_ID.fullmatch(dep_id), (
        f"CreateDeployment for {what} returned a deploymentId that is not a lowercase UUID "
        f"({len(dep_id) if isinstance(dep_id, str) else type(dep_id).__name__})"
    )
    return dep_id


def _group_arn_is(ctx, arn: str, name: str) -> None:
    assert re.fullmatch(
        rf"arn:[^:]+:iot:{re.escape(ctx.region)}:{ctx.account}:thinggroup/{re.escape(name)}", arn
    ), f"CreateThingGroup returned an ARN of unexpected form: {arn!r}"


def _retire(gg, deployment_id: str) -> None:
    """Cancel an ACTIVE deployment and wait it out, then delete it."""
    try:
        if gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"] == "ACTIVE":
            gg.cancel_deployment(deploymentId=deployment_id)
            deadline = time.monotonic() + 60
            while gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"] == "ACTIVE":
                if time.monotonic() > deadline:
                    raise AssertionError("deployment still ACTIVE 60s after its cancel")
                time.sleep(2)
        gg.delete_deployment(deploymentId=deployment_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListDeployments accepts a parentTargetArn naming an IoT thing and lists nothing for it, not
    even the thing's own deployment, while the parent group's ARN lists the group's subdeployment.

    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_ListDeployments.html
    """
    gg = ctx.client("greengrassv2")
    iot = ctx.client("iot")
    tag = [{"Key": "sim2real", "Value": "thing-parent-filter"}]

    parent = ctx.unique_name("sim2real-ggv2-par-")
    parent_arn = iot.create_thing_group(thingGroupName=parent, tags=tag)["thingGroupArn"]
    ctx.on_cleanup(_gone_unless(lambda: iot.delete_thing_group(thingGroupName=parent),
                                "ResourceNotFoundException"))
    _group_arn_is(ctx, parent_arn, parent)
    child = ctx.unique_name("sim2real-ggv2-sub-")
    child_arn = iot.create_thing_group(thingGroupName=child, tags=tag)["thingGroupArn"]
    ctx.on_cleanup(_gone_unless(lambda: iot.delete_thing_group(thingGroupName=child),
                                "ResourceNotFoundException"))
    _group_arn_is(ctx, child_arn, child)
    device = ctx.unique_name("sim2real-ggv2-dev-")
    device_arn = iot.create_thing(thingName=device)["thingArn"]
    ctx.on_cleanup(_gone_unless(lambda: iot.delete_thing(thingName=device),
                                "ResourceNotFoundException"))
    assert re.fullmatch(
        rf"arn:[^:]+:iot:{re.escape(ctx.region)}:{ctx.account}:thing/{re.escape(device)}",
        device_arn,
    ), f"CreateThing returned an ARN of unexpected form: {device_arn!r}"

    top = gg.create_deployment(targetArn=parent_arn, deploymentName=parent, tags=_LABEL)
    ctx.on_cleanup(lambda d=top["deploymentId"]: _retire(gg, d))
    top_id = _deployment_id(top, "the parent group")
    sub = gg.create_deployment(targetArn=child_arn, parentTargetArn=parent_arn,
                               deploymentName=child, tags=_LABEL)
    ctx.on_cleanup(lambda d=sub["deploymentId"]: _retire(gg, d))
    sub_id = _deployment_id(sub, "the subgroup")
    assert sub_id != top_id, "the subdeployment reused the parent deployment's id"

    deadline = time.monotonic() + 60
    while (sub_id, child_arn) not in (rows := _children_of(gg, parent_arn)):
        if time.monotonic() > deadline:
            raise AssertionError(f"the subdeployment never listed under its parent; saw {rows!r}")
        time.sleep(2)
    assert rows == [(sub_id, child_arn)], (
        f"the parent filter listed {len(rows)} row(s), expected only the subdeployment"
    )

    own = gg.create_deployment(targetArn=device_arn, deploymentName=device, tags=_LABEL)
    ctx.on_cleanup(lambda d=own["deploymentId"]: _retire(gg, d))
    own_id = _deployment_id(own, "the thing")
    assert own_id not in (top_id, sub_id), "the thing's deployment reused an earlier deployment id"
    deadline = time.monotonic() + 60
    while own_id not in (direct := [
        d["deploymentId"] for d in gg.list_deployments(targetArn=device_arn)["deployments"]
    ]):
        if time.monotonic() > deadline:
            raise AssertionError(f"the thing's own deployment never listed by target; saw {direct!r}")
        time.sleep(2)

    under_thing = _children_of(gg, device_arn)
    assert under_thing == [], (
        f"parentTargetArn naming a thing listed {len(under_thing)} row(s), expected none"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

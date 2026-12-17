"""subdeployment-to-thing-target-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subdeployment-to-thing-target-rejected"
GROUP = "subdeployment"
SERVICES = ["greengrassv2", "iot"]


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    accepted.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but returned {sorted(accepted)!r}")


def _quiet_missing(undo, *missing):
    """A cleanup that treats only the resource's not-found codes as success."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _drop_deployment(gg, deployment_id):
    """Cancel while ACTIVE, wait for the cancel to land, then delete."""
    try:
        status = gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status == "ACTIVE":
        gg.cancel_deployment(deploymentId=deployment_id)
        deadline = time.monotonic() + 60
        while gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"] == "ACTIVE":
            if time.monotonic() > deadline:
                raise AssertionError(f"deployment {deployment_id} still ACTIVE 60s after cancel")
            time.sleep(2)
    _quiet_missing(lambda: gg.delete_deployment(deploymentId=deployment_id),
                   "ResourceNotFoundException")()


def _deployment_ids(gg, target_arn):
    return [d["deploymentId"]
            for page in gg.get_paginator("list_deployments").paginate(
                targetArn=target_arn, historyFilter="ALL")
            for d in page["deployments"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A subdeployment of a thing-group deployment that targets an IoT thing is refused and leaves
    no deployment; the same subdeployment to a thing group is accepted with its own IoT job.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/create-subdeployments.html
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")
    label = [{"Key": "sim2real", "Value": CHECK}]

    fleet = ctx.unique_name("sim2real-xsvc-parent-")
    fleet_arn = iot.create_thing_group(thingGroupName=fleet, tags=label)["thingGroupArn"]
    ctx.on_cleanup(_quiet_missing(lambda: iot.delete_thing_group(thingGroupName=fleet),
                                  "ResourceNotFoundException"))
    subset = ctx.unique_name("sim2real-xsvc-subset-")
    subset_arn = iot.create_thing_group(thingGroupName=subset, tags=label)["thingGroupArn"]
    ctx.on_cleanup(_quiet_missing(lambda: iot.delete_thing_group(thingGroupName=subset),
                                  "ResourceNotFoundException"))
    device = ctx.unique_name("sim2real-xsvc-core-")
    device_arn = iot.create_thing(thingName=device)["thingArn"]
    ctx.on_cleanup(_quiet_missing(lambda: iot.delete_thing(thingName=device),
                                  "ResourceNotFoundException"))

    parent = gg.create_deployment(targetArn=fleet_arn, deploymentName=fleet, components={},
                                  tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda d=parent["deploymentId"]: _drop_deployment(gg, d))

    got = _refusal(lambda: gg.create_deployment(
        targetArn=device_arn, parentTargetArn=fleet_arn, deploymentName=f"{fleet}-sub",
        components={}, tags={"sim2real": CHECK}))
    assert got == ("ValidationException",
                   "Invalid Input: Subdeployment target must be a thing group."), (
        f"a subdeployment targeting a thing answered {got!r}")
    stray = _deployment_ids(gg, device_arn)
    assert stray == [], f"the refused subdeployment still left {len(stray)} deployment(s) on the thing"

    sub = gg.create_deployment(targetArn=subset_arn, parentTargetArn=fleet_arn,
                               deploymentName=f"{fleet}-sub", components={},
                               tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda d=sub["deploymentId"]: _drop_deployment(gg, d))
    read = gg.get_deployment(deploymentId=sub["deploymentId"])
    assert (read["targetArn"], read.get("parentTargetArn")) == (subset_arn, fleet_arn), (
        "the accepted subdeployment reads back target/parent equal = "
        f"{(read['targetArn'] == subset_arn, read.get('parentTargetArn') == fleet_arn)!r}")
    assert read["deploymentStatus"] == "ACTIVE", (
        f"the accepted subdeployment is {read['deploymentStatus']!r}, expected 'ACTIVE'")
    job = iot.describe_job(jobId=sub["iotJobId"])["job"]
    assert job["targets"] == [subset_arn], (
        f"the subdeployment's IoT job targets {len(job['targets'])} ARN(s); "
        f"equal to [subset ARN]={job['targets'] == [subset_arn]}")
    assert _deployment_ids(gg, subset_arn) == [sub["deploymentId"]], (
        "ListDeployments for the subset group does not list exactly the accepted subdeployment")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

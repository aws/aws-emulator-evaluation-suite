"""subdeployment-thing-target-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "subdeployment-thing-target-rejected"
GROUP = "validation"
SERVICES = ["greengrassv2", "iot"]

_LABEL = {"sim2real": "ggv2-subdeployment"}
_ID_SHAPES = (
    ("deploymentId", re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")),
    ("iotJobId", re.compile(r"[a-zA-Z0-9_-]{1,64}")),
    ("iotJobArn", re.compile(r"arn:[^:]*:iot:[^:]+:[0-9]+:job/.+")),
)


def _check_ids(which, made):
    """Each id CreateDeployment returns has its documented form, and the ARN names the job id."""
    for key, form in _ID_SHAPES:
        assert form.fullmatch(made[key]), f"the {which} deployment's {key} has an unexpected form"
    assert made["iotJobArn"].endswith(f":job/{made['iotJobId']}"), (
        f"the {which} deployment's iotJobArn does not end with its iotJobId"
    )


def _error_of(call):
    """(code, message) the call is refused with; an accepted call fails the check."""
    try:
        resp = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the subdeployment was accepted: deploymentId present={'deploymentId' in resp}")


def _for_target(ggv2, arn):
    hits = []
    for page in ggv2.get_paginator("list_deployments").paginate(historyFilter="ALL"):
        hits += [d for d in page["deployments"] if d.get("targetArn") == arn]
    return hits


def _finish(ggv2, iot, deployment_id, job_id):
    """Cancel and delete one deployment, then wait for its IoT job to be gone or deleting."""
    try:
        ggv2.cancel_deployment(deploymentId=deployment_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    sleep_s = 1.0
    for k in range(8):
        try:
            ggv2.delete_deployment(deploymentId=deployment_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                break
            # refused until the cancel lands
            if code not in ("ConflictException", "ValidationException") or k == 7:
                raise
        time.sleep(sleep_s)
        sleep_s = min(sleep_s * 2, 4.0)
    deadline = time.monotonic() + 20
    while True:
        try:
            now = iot.describe_job(jobId=job_id)["job"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if now == "DELETION_IN_PROGRESS":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"IoT job still {now!r} after its deployment was deleted")
        time.sleep(2)


def _delete_parent_group(iot, name):
    """Delete a parent group, waiting out a child group whose own delete has not settled."""
    pause = 1.0
    for n in range(8):
        try:
            iot.delete_thing_group(thingGroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "InvalidRequestException" or n == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 4.0)


def _tolerate_missing(call):
    def undo():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


@tags(
    "axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
)
def run(ctx) -> None:
    """A subdeployment (parentTargetArn set) whose target is a thing is refused and creates nothing
    for it, while the same subdeployment aimed at a child thing group is accepted, keeps its parent
    and is backed by an IoT job on the child group.

    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_CreateDeployment.html
    """
    ggv2 = ctx.client("greengrassv2")
    iot = ctx.client("iot")
    tag = [{"Key": "sim2real", "Value": "ggv2-subdeployment"}]

    parent = ctx.unique_name("sim2real-xsvc-ggsp-")
    parent_arn = iot.create_thing_group(thingGroupName=parent, tags=tag)["thingGroupArn"]
    ctx.on_cleanup(lambda: _delete_parent_group(iot, parent))
    child = ctx.unique_name("sim2real-xsvc-ggsc-")
    child_arn = iot.create_thing_group(
        thingGroupName=child, parentGroupName=parent, tags=tag)["thingGroupArn"]
    ctx.on_cleanup(_tolerate_missing(lambda: iot.delete_thing_group(thingGroupName=child)))
    thing = ctx.unique_name("sim2real-xsvc-ggst-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_tolerate_missing(lambda: iot.delete_thing(thingName=thing)))
    iot.add_thing_to_thing_group(thingGroupName=child, thingName=thing)

    top = ggv2.create_deployment(
        targetArn=parent_arn, deploymentName=ctx.unique_name("sim2real-xsvc-ggspd-"), tags=_LABEL)
    ctx.on_cleanup(lambda d=top["deploymentId"], j=top["iotJobId"]: _finish(ggv2, iot, d, j))
    _check_ids("parent", top)

    name = ctx.unique_name("sim2real-xsvc-ggssd-")
    got = _error_of(lambda: ggv2.create_deployment(
        targetArn=thing_arn, parentTargetArn=parent_arn, deploymentName=name, tags=_LABEL))
    assert got == (
        "ValidationException", "Invalid Input: Subdeployment target must be a thing group.",
    ), f"a thing-targeted subdeployment gave {got!r}"
    left = _for_target(ggv2, thing_arn)
    assert left == [], f"the refused subdeployment left {len(left)} deployment(s) on the thing"

    sub = ggv2.create_deployment(
        targetArn=child_arn, parentTargetArn=parent_arn, deploymentName=name, tags=_LABEL)
    ctx.on_cleanup(lambda d=sub["deploymentId"], j=sub["iotJobId"]: _finish(ggv2, iot, d, j))
    _check_ids("sub", sub)
    read = ggv2.get_deployment(deploymentId=sub["deploymentId"])
    assert (read["targetArn"], read.get("parentTargetArn")) == (child_arn, parent_arn), (
        f"the subdeployment reads target/parent {read['targetArn']!r}/{read.get('parentTargetArn')!r}"
    )
    job = iot.describe_job(jobId=sub["iotJobId"])["job"]
    assert job["targets"] == [child_arn], f"the subdeployment's IoT job targets {job['targets']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

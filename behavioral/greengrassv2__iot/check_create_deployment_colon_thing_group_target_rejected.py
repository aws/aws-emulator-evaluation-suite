"""create-deployment-colon-thing-group-target-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-deployment-colon-thing-group-target-rejected"
GROUP = "deployment-targeting"
SERVICES = ["greengrassv2", "iot"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_JOB_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_COLON_WORDING = "we currently do not support `:` in the Greengrass core device name or the Iot thing group name"


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(ctx, ggv2, fn):
    """``(code, message)`` of the error ``fn`` raises. An accepted deployment is deleted, then fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    dep = result["deploymentId"]
    ctx.on_cleanup(_teardown(lambda: ggv2.delete_deployment(deploymentId=dep), "ResourceNotFoundException"))
    ctx.on_cleanup(_teardown(lambda: ggv2.cancel_deployment(deploymentId=dep), "ResourceNotFoundException"))
    raise AssertionError(f"the deployment was expected to be refused but was created: {result!r}")


def _job_phase(iot, job_id: str) -> str:
    try:
        return iot.describe_job(jobId=job_id)["job"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "UNKNOWN_JOB"
        raise


def _end_deployment(ggv2, iot, deployment_id: str, job_id: str) -> None:
    """Cancel and delete a deployment, then wait until its managed IoT job is being removed."""
    _teardown(lambda: ggv2.cancel_deployment(deploymentId=deployment_id), "ResourceNotFoundException")()
    _teardown(lambda: ggv2.delete_deployment(deploymentId=deployment_id), "ResourceNotFoundException")()
    deadline = time.monotonic() + 45
    while _job_phase(iot, job_id) not in ("DELETION_IN_PROGRESS", "UNKNOWN_JOB"):
        if time.monotonic() > deadline:
            raise AssertionError(f"IoT job {job_id} still present 45s after its deployment was deleted")
        time.sleep(2)


def _all_targets(ggv2) -> set:
    pages = ggv2.get_paginator("list_deployments").paginate(historyFilter="ALL")
    return {d["targetArn"] for p in pages for d in p["deployments"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """IoT accepts a thing group name containing a colon, but CreateDeployment refuses that group
    as a target and records no deployment; the same name without the colon is accepted.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/manual-installation.html
    """
    ggv2 = ctx.client("greengrassv2")
    iot = ctx.client("iot")

    plain = ctx.unique_name("sim2real-xsvc-ggplain-")
    group = plain.replace("ggplain-", "ggplain:", 1)
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing_group(thingGroupName=group), "ResourceNotFoundException"))
    described = iot.describe_thing_group(thingGroupName=group)
    assert described["thingGroupArn"] == group_arn, f"the colon group reads back as {described['thingGroupArn']!r}"

    got = _refused(ctx, ggv2, lambda: ggv2.create_deployment(
        targetArn=group_arn, deploymentName=ctx.unique_name("sim2real-xsvc-ggcolon-"),
        tags={"sim2real": CHECK},
    ))
    code, message = got
    assert code == "ValidationException", f"a colon thing group target gave code {code!r}: {message!r}"
    assert message.startswith("targetArn is invalid: ") and message.endswith(f"thing group name{group_arn}"), (
        f"the refusal message does not open on the invalid targetArn and close on the group ARN: {message!r}"
    )
    assert _COLON_WORDING in message and group_arn in message, (
        f"the refusal message does not name both the colon restriction and the group ARN: {message!r}"
    )
    assert group_arn not in _all_targets(ggv2), "a deployment was recorded for the colon thing group"

    plain_arn = iot.create_thing_group(
        thingGroupName=plain, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing_group(thingGroupName=plain), "ResourceNotFoundException"))
    control = ggv2.create_deployment(
        targetArn=plain_arn, deploymentName=ctx.unique_name("sim2real-xsvc-ggplaind-"),
        tags={"sim2real": CHECK},
    )
    ctrl_id, ctrl_job = control["deploymentId"], control["iotJobId"]
    ctx.on_cleanup(lambda d=ctrl_id, j=ctrl_job: _end_deployment(ggv2, iot, d, j))
    assert _UUID.match(ctrl_id), f"the control deploymentId is not a UUID: {ctrl_id!r}"
    assert _JOB_ID.match(ctrl_job), f"the control iotJobId is not an IoT job id: {ctrl_job!r}"
    arn_head = ":".join(plain_arn.split(":")[:5])
    assert control["iotJobArn"] == f"{arn_head}:job/{ctrl_job}", (
        f"the control iotJobArn {control['iotJobArn']!r} is not the job {ctrl_job!r} in the group's account and Region"
    )
    fetched = ggv2.get_deployment(deploymentId=ctrl_id)
    assert fetched["targetArn"] == plain_arn, f"the control deployment targets {fetched['targetArn']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

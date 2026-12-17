"""cancel-deployment-cancels-iot-job-and-member-execution."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-deployment-cancels-iot-job-and-member-execution"
GROUP = "propagation"
SERVICES = ["greengrassv2", "iot"]

_DEPLOYMENT_ID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")
_IOT_JOB_ID = re.compile(r"[a-zA-Z0-9_-]{1,64}")
_IOT_JOB_ARN = re.compile(r"arn:[^:]*:iot:[^:]+:[0-9]+:job/.+")


def _poll(read, accept, budget_s, what):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if accept(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {value!r} after {budget_s}s")
        time.sleep(2)


def _execution_of(iot, job_id, thing_arn):
    for page in iot.get_paginator("list_job_executions_for_job").paginate(jobId=job_id):
        for row in page["executionSummaries"]:
            if row["thingArn"] == thing_arn:
                return row["jobExecutionSummary"]["status"]
    return None


def _remove_deployment(ggv2, iot, deployment_id, job_id):
    """Delete the (canceled) deployment and wait until its IoT job is gone or deleting."""
    try:
        ggv2.cancel_deployment(deploymentId=deployment_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    gap = 1.0
    for i in range(8):
        try:
            ggv2.delete_deployment(deploymentId=deployment_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                break
            # refused until the cancel has taken effect
            if code not in ("ConflictException", "ValidationException") or i == 7:
                raise
        time.sleep(gap)
        gap = min(gap * 2, 4.0)
    deadline = time.monotonic() + 20
    while True:
        try:
            st = iot.describe_job(jobId=job_id)["job"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if st == "DELETION_IN_PROGRESS":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"IoT job is {st!r} after its deployment was deleted")
        time.sleep(2)


def _quiet_missing(call):
    def undo():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    return undo


@tags(
    "axis:happy-path", "cap:c4", "concern:representation", "plane:control",
)
def run(ctx) -> None:
    """Canceling a Greengrass deployment cancels the IoT job behind it and the group member's
    queued execution, while an untouched twin deployment's job and execution stay as they were.

    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_CancelDeployment.html
    """
    ggv2 = ctx.client("greengrassv2")
    iot = ctx.client("iot")
    tag = [{"Key": "sim2real", "Value": "ggv2-cancel-job"}]

    legs = {}
    for leg in ("cancel", "twin"):
        group = ctx.unique_name(f"sim2real-xsvc-ggc{leg[0]}g-")
        group_arn = iot.create_thing_group(thingGroupName=group, tags=tag)["thingGroupArn"]
        ctx.on_cleanup(_quiet_missing(lambda g=group: iot.delete_thing_group(thingGroupName=g)))
        thing = ctx.unique_name(f"sim2real-xsvc-ggc{leg[0]}t-")
        thing_arn = iot.create_thing(thingName=thing)["thingArn"]
        ctx.on_cleanup(_quiet_missing(lambda t=thing: iot.delete_thing(thingName=t)))
        iot.add_thing_to_thing_group(thingGroupName=group, thingName=thing)
        made = ggv2.create_deployment(
            targetArn=group_arn, deploymentName=ctx.unique_name("sim2real-xsvc-ggcd-"),
            tags={"sim2real": "ggv2-cancel-job"},
        )
        dep, job = made["deploymentId"], made["iotJobId"]
        ctx.on_cleanup(lambda d=dep, j=job: _remove_deployment(ggv2, iot, d, j))
        assert _DEPLOYMENT_ID.fullmatch(dep), f"{leg} deploymentId is not a UUID"
        assert _IOT_JOB_ID.fullmatch(job), f"{leg} iotJobId breaks the IoT job id pattern"
        arn = made["iotJobArn"]
        assert _IOT_JOB_ARN.fullmatch(arn) and arn.endswith(f":job/{job}"), (
            f"{leg} iotJobArn does not name the job iotJobId gives"
        )
        legs[leg] = (dep, job, thing, thing_arn)

    for leg, (_, job, _, thing_arn) in legs.items():
        st = _poll(lambda j=job, a=thing_arn: _execution_of(iot, j, a), lambda s: s is not None,
                   120, f"{leg} member execution")
        assert st == "QUEUED", f"{leg} member execution is {st!r} before the cancel, expected QUEUED"

    dep, job, thing, thing_arn = legs["cancel"]
    ggv2.cancel_deployment(deploymentId=dep)

    status = _poll(lambda: ggv2.get_deployment(deploymentId=dep)["deploymentStatus"],
                   lambda s: s != "ACTIVE", 120, "deployment status after cancel")
    assert status == "CANCELED", f"the canceled deployment reads {status!r}"
    job_status = _poll(lambda: iot.describe_job(jobId=job)["job"]["status"],
                       lambda s: s not in ("IN_PROGRESS", "CANCELLATION_IN_PROGRESS"), 120,
                       "IoT job status after the deployment was canceled")
    assert job_status == "CANCELED", f"the canceled deployment's IoT job is {job_status!r}"
    ex = _poll(lambda: iot.describe_job_execution(jobId=job, thingName=thing)["execution"]["status"],
               lambda s: s != "QUEUED", 120, "member execution after the cancel")
    assert ex == "CANCELED", f"the member's execution is {ex!r} after the cancel, expected CANCELED"

    t_dep, t_job, t_thing, _ = legs["twin"]
    assert ggv2.get_deployment(deploymentId=t_dep)["deploymentStatus"] == "ACTIVE", (
        "the twin deployment left alone is no longer ACTIVE"
    )
    twin_job = iot.describe_job(jobId=t_job)["job"]["status"]
    assert twin_job == "IN_PROGRESS", f"the twin's IoT job is {twin_job!r}, expected IN_PROGRESS"
    twin_ex = iot.describe_job_execution(jobId=t_job, thingName=t_thing)["execution"]["status"]
    assert twin_ex == "QUEUED", f"the twin member's execution is {twin_ex!r}, expected QUEUED"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

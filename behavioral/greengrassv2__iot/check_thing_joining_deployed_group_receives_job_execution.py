"""thing-joining-deployed-group-receives-job-execution."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "thing-joining-deployed-group-receives-job-execution"
GROUP = "propagation"
SERVICES = ["greengrassv2", "iot"]

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_JOB_ID = re.compile(r"[a-zA-Z0-9_-]{1,64}")
_JOB_ARN = re.compile(r"arn:[^:]*:iot:[^:]+:[0-9]+:job/.+")


def _member_status(iot, job_id, thing_arn):
    """The job execution status of ``thing_arn`` under ``job_id``, or None when it has none."""
    for page in iot.get_paginator("list_job_executions_for_job").paginate(jobId=job_id):
        for row in page["executionSummaries"]:
            if row["thingArn"] == thing_arn:
                return row["jobExecutionSummary"]["status"]
    return None


def _wait_for(read, budget_s, what):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value is not None:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not appear within {budget_s}s")
        time.sleep(2)


def _close(ggv2, iot, deployment_id, job_id):
    """Cancel and delete the deployment and wait for its IoT job to be deleted or deleting."""
    try:
        ggv2.cancel_deployment(deploymentId=deployment_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    wait = 1.0
    for tries in range(8):
        try:
            ggv2.delete_deployment(deploymentId=deployment_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                break
            # refused while the cancel is still settling
            if code not in ("ConflictException", "ValidationException") or tries == 7:
                raise
        time.sleep(wait)
        wait = min(wait * 2, 4.0)
    deadline = time.monotonic() + 20
    while True:
        try:
            job_status = iot.describe_job(jobId=job_id)["job"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if job_status == "DELETION_IN_PROGRESS":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"IoT job still {job_status!r} after its deployment was deleted")
        time.sleep(2)


def _undo(call, missing):
    def run_it():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise
    return run_it


@tags(
    "axis:happy-path", "cap:c4", "concern:representation", "plane:control",
)
def run(ctx) -> None:
    """A thing added to a thing group after a Greengrass deployment targets it gets a QUEUED
    execution of the deployment's continuous IoT job, and a thing kept outside the group gets none.

    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_CreateDeployment.html
    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/key-concepts-jobs.html
    """
    ggv2 = ctx.client("greengrassv2")
    iot = ctx.client("iot")
    tag = [{"Key": "sim2real", "Value": "ggv2-late-member"}]

    group = ctx.unique_name("sim2real-xsvc-gglg-")
    group_arn = iot.create_thing_group(thingGroupName=group, tags=tag)["thingGroupArn"]
    ctx.on_cleanup(_undo(lambda: iot.delete_thing_group(thingGroupName=group),
                         "ResourceNotFoundException"))
    early = ctx.unique_name("sim2real-xsvc-ggle-")
    early_arn = iot.create_thing(thingName=early)["thingArn"]
    ctx.on_cleanup(_undo(lambda: iot.delete_thing(thingName=early), "ResourceNotFoundException"))
    iot.add_thing_to_thing_group(thingGroupName=group, thingName=early)
    late = ctx.unique_name("sim2real-xsvc-ggll-")
    late_arn = iot.create_thing(thingName=late)["thingArn"]
    ctx.on_cleanup(_undo(lambda: iot.delete_thing(thingName=late), "ResourceNotFoundException"))
    outsider = ctx.unique_name("sim2real-xsvc-gglo-")
    outsider_arn = iot.create_thing(thingName=outsider)["thingArn"]
    ctx.on_cleanup(_undo(lambda: iot.delete_thing(thingName=outsider), "ResourceNotFoundException"))

    created = ggv2.create_deployment(
        targetArn=group_arn, deploymentName=ctx.unique_name("sim2real-xsvc-ggld-"),
        tags={"sim2real": "ggv2-late-member"},
    )
    deployment_id, job_id = created["deploymentId"], created["iotJobId"]
    ctx.on_cleanup(lambda: _close(ggv2, iot, deployment_id, job_id))
    assert _UUID.fullmatch(deployment_id), f"deploymentId is not a UUID ({len(deployment_id)} chars)"
    assert _JOB_ID.fullmatch(job_id), f"iotJobId breaks the IoT job id pattern ({len(job_id)} chars)"
    assert _JOB_ARN.fullmatch(created["iotJobArn"]) and created["iotJobArn"].endswith(
        f":job/{job_id}"), "iotJobArn is not the IoT job ARN of iotJobId"

    first = _wait_for(lambda: _member_status(iot, job_id, early_arn), 120, "the early member's execution")
    assert first == "QUEUED", f"the early member's execution is {first!r}, expected QUEUED"

    iot.add_thing_to_thing_group(thingGroupName=group, thingName=late)
    joined = _wait_for(lambda: _member_status(iot, job_id, late_arn), 180, "the late member's execution")
    assert joined == "QUEUED", f"the late member's execution is {joined!r}, expected QUEUED"

    described = iot.describe_job_execution(jobId=job_id, thingName=late)["execution"]
    assert (described["status"], described["thingArn"]) == ("QUEUED", late_arn), (
        f"DescribeJobExecution for the late member reads {described['status']!r}"
    )
    outside = _member_status(iot, job_id, outsider_arn)
    assert outside is None, f"a thing outside the group has a {outside!r} execution of the job"
    refusal = None
    try:
        iot.describe_job_execution(jobId=job_id, thingName=outsider)
    except ClientError as exc:
        # the run's thing name and job id are masked so the run-independent wording is compared whole
        refusal = (
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", "").replace(outsider, "<thing>")
            .replace(job_id, "<job>"),
        )
    assert refusal == (
        "ResourceNotFoundException",
        "Job execution for thing <thing> cannot be found within job <job>.",
    ), f"DescribeJobExecution for the non-member answered {refusal!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

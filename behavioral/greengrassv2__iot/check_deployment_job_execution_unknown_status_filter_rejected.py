"""deployment-job-execution-unknown-status-filter-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-job-execution-unknown-status-filter-rejected"
GROUP = "validation"
SERVICES = ["greengrassv2", "iot"]

_TAG = [{"Key": "sim2real", "Value": "ggv2-exec-filter"}]
_UUID_FORM = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_JOB_ID_FORM = re.compile(r"[a-zA-Z0-9_-]{1,64}")
_JOB_ARN_FORM = re.compile(r"arn:[^:]*:iot:[^:]+:[0-9]+:job/.+")


def _refused(call):
    """(code, message) from the ClientError ``call`` raises; acceptance fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the filter was accepted and returned {out.get('executionSummaries')!r}")


def _executions(iot, job_id, **status):
    rows = []
    for page in iot.get_paginator("list_job_executions_for_job").paginate(jobId=job_id, **status):
        rows += page["executionSummaries"]
    return rows


def _await_execution(iot, job_id, thing_arn, budget_s=120.0):
    """Poll the job's executions until the member thing has one; returns its status."""
    deadline = time.monotonic() + budget_s
    while True:
        for row in _executions(iot, job_id):
            if row["thingArn"] == thing_arn:
                return row["jobExecutionSummary"]["status"]
        if time.monotonic() > deadline:
            raise AssertionError(f"no job execution for the group member within {budget_s}s")
        time.sleep(2)


def _end_deployment(ggv2, iot, deployment_id, job_id):
    """Cancel, then delete the deployment; its IoT job must end up gone or deleting."""
    try:
        ggv2.cancel_deployment(deploymentId=deployment_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    pause = 1.0
    for n in range(8):
        try:
            ggv2.delete_deployment(deploymentId=deployment_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                break
            # refused until the cancel settles
            if code not in ("ConflictException", "ValidationException") or n == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 4.0)
    deadline = time.monotonic() + 20
    while True:
        try:
            state = iot.describe_job(jobId=job_id)["job"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state == "DELETION_IN_PROGRESS":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted deployment's IoT job is still {state!r}")
        time.sleep(2)


def _gone_ok(call, code):
    def undo():
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return undo


@tags(
    "axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
)
def run(ctx) -> None:
    """The IoT job behind a Greengrass deployment lists its member's QUEUED execution under the
    QUEUED filter and not under SUCCEEDED, and a status outside the eight documented values is
    refused rather than read as an empty filter.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_ListJobExecutionsForJob.html
    """
    ggv2 = ctx.client("greengrassv2")
    iot = ctx.client("iot")

    group = ctx.unique_name("sim2real-xsvc-ggexg-")
    group_arn = iot.create_thing_group(thingGroupName=group, tags=_TAG)["thingGroupArn"]
    ctx.on_cleanup(_gone_ok(lambda: iot.delete_thing_group(thingGroupName=group),
                            "ResourceNotFoundException"))
    thing = ctx.unique_name("sim2real-xsvc-ggext-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_gone_ok(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))
    iot.add_thing_to_thing_group(thingGroupName=group, thingName=thing)

    created = ggv2.create_deployment(
        targetArn=group_arn, deploymentName=ctx.unique_name("sim2real-xsvc-ggexd-"),
        tags={"sim2real": "ggv2-exec-filter"},
    )
    deployment_id, job_id = created["deploymentId"], created["iotJobId"]
    ctx.on_cleanup(lambda: _end_deployment(ggv2, iot, deployment_id, job_id))
    assert _UUID_FORM.fullmatch(deployment_id), "the new deploymentId is not a lowercase UUID"
    assert _JOB_ID_FORM.fullmatch(job_id), "the new iotJobId breaks the IoT job id pattern"
    job_arn = created["iotJobArn"]
    assert _JOB_ARN_FORM.fullmatch(job_arn) and job_arn.endswith(f":job/{job_id}"), (
        "iotJobArn is not an IoT job ARN ending in iotJobId"
    )

    status = _await_execution(iot, job_id, thing_arn)
    assert status == "QUEUED", f"an untouched member's execution is {status!r}, expected QUEUED"

    queued = [r["thingArn"] for r in _executions(iot, job_id, status="QUEUED")]
    assert queued == [thing_arn], f"status=QUEUED listed {len(queued)} execution(s), expected the member"
    done = _executions(iot, job_id, status="SUCCEEDED")
    assert done == [], f"status=SUCCEEDED listed {len(done)} execution(s), expected none"

    got = _refused(lambda: iot.list_job_executions_for_job(jobId=job_id, status="ACTIVE"))
    assert got == (
        "InvalidRequestException",
        "1 validation error detected: Value 'ACTIVE' at 'status' failed to satisfy constraint: "
        "Member must satisfy enum value set: "
        "[REMOVED, SUCCEEDED, TIMED_OUT, IN_PROGRESS, QUEUED, CANCELED, FAILED, REJECTED]",
    ), f"status=ACTIVE gave {got!r}"

    for_thing = []
    for page in iot.get_paginator("list_job_executions_for_thing").paginate(
            thingName=thing, status="QUEUED"):
        for_thing += [r["jobId"] for r in page["executionSummaries"]]
    assert for_thing == [job_id], f"the thing's QUEUED executions are {for_thing!r}, expected the job"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

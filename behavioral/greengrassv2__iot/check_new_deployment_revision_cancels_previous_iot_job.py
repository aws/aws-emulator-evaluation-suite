"""new-deployment-revision-cancels-previous-iot-job."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "new-deployment-revision-cancels-previous-iot-job"
GROUP = "deployment-jobs"
SERVICES = ["greengrassv2", "iot"]


def _wait_for(read, done, what: str, budget_s: float = 120.0):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _check_returned_ids(made: dict, group_arn: str) -> None:
    """The ids CreateDeployment returns: a UUID deployment, an IoT job id and that job's ARN."""
    dep, job = made["deploymentId"], made["iotJobId"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", dep), (
        f"deploymentId is not a lowercase UUID ({len(dep)} chars)"
    )
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", job), (
        f"iotJobId does not match the IoT JobId pattern ({len(job)} chars)"
    )
    assert made["iotJobArn"] == group_arn.split(":thinggroup/")[0] + f":job/{job}", (
        "iotJobArn does not name iotJobId in the thing group's partition, Region and account"
    )


def _retire(gg, deployment_id: str) -> None:
    """Cancel then delete one deployment; a deployment already gone is fine."""
    try:
        gg.cancel_deployment(deploymentId=deployment_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for attempt in range(8):
        try:
            gg.delete_deployment(deploymentId=deployment_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # The cancel may not have settled yet; only that refusal is waited out.
            if code != "ConflictException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 8))


def _jobs_for_group(iot, group_name: str, status: str) -> set:
    ids = set()
    for page in iot.get_paginator("list_jobs").paginate(thingGroupName=group_name, status=status):
        ids.update(j["jobId"] for j in page["jobs"])
    return ids


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Creating a second deployment for the same thing group cancels the IoT job of the first
    revision, while the new revision's IoT job stays IN_PROGRESS on that group.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/check-deployment-status.html
    """
    gg = ctx.client("greengrassv2")
    iot = ctx.client("iot")

    group_name = ctx.unique_name("sim2real-xsvc-ggrev-")
    group_arn = iot.create_thing_group(
        thingGroupName=group_name, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(lambda: iot.delete_thing_group(thingGroupName=group_name))

    first = gg.create_deployment(
        targetArn=group_arn, deploymentName=f"{group_name}-r1", tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(lambda d=first["deploymentId"]: _retire(gg, d))
    _check_returned_ids(first, group_arn)
    first_job = first["iotJobId"]

    job = _wait_for(
        lambda: iot.describe_job(jobId=first_job)["job"],
        lambda j: j["status"] == "IN_PROGRESS",
        "first revision's IoT job IN_PROGRESS",
    )
    assert job["targets"] == [group_arn], (
        f"first revision's IoT job targets {job['targets']!r}, expected only the deployment's group"
    )
    assert job["targetSelection"] == "CONTINUOUS", (
        f"a deployment's IoT job should be CONTINUOUS, got {job['targetSelection']!r}"
    )

    second = gg.create_deployment(
        targetArn=group_arn, deploymentName=f"{group_name}-r2", tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(lambda d=second["deploymentId"]: _retire(gg, d))
    _check_returned_ids(second, group_arn)
    second_job = second["iotJobId"]
    assert second_job != first_job, "the second revision reused the first revision's IoT job id"

    superseded = _wait_for(
        lambda: iot.describe_job(jobId=first_job)["job"]["status"],
        lambda s: s != "IN_PROGRESS",
        "first revision's IoT job leaving IN_PROGRESS",
    )
    assert superseded == "CANCELED", f"first revision's IoT job is {superseded!r}"

    current = _wait_for(
        lambda: iot.describe_job(jobId=second_job)["job"],
        lambda j: j["status"] == "IN_PROGRESS",
        "second revision's IoT job IN_PROGRESS",
    )
    assert current["targets"] == [group_arn], (
        f"second revision's IoT job targets {current['targets']!r}, expected only the group"
    )

    in_progress = _wait_for(
        lambda: _jobs_for_group(iot, group_name, "IN_PROGRESS"),
        lambda ids: second_job in ids and first_job not in ids,
        "ListJobs IN_PROGRESS on the group naming only the second revision's job",
    )
    assert first_job not in in_progress, "the superseded job is still listed IN_PROGRESS"
    still = iot.describe_job(jobId=first_job)["job"]["status"]
    assert still == "CANCELED", f"superseded IoT job moved on from CANCELED to {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

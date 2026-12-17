"""thing-group-deployment-job-reaches-thing-added-later."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "thing-group-deployment-job-reaches-thing-added-later"
GROUP = "deployment-targeting"
SERVICES = ["greengrassv2", "iot"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_JOB_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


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


def _wait_for(read, done, what: str, budget_s: float = 120.0):
    """Poll ``read()`` until ``done(value)``; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


def _job_state(iot, job_id: str) -> str:
    try:
        return iot.describe_job(jobId=job_id)["job"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _retire_deployment(ggv2, iot, deployment_id: str, job_id: str) -> None:
    """Cancel and delete the deployment; its managed IoT job must then be deleting or gone."""
    _teardown(lambda: ggv2.cancel_deployment(deploymentId=deployment_id), "ResourceNotFoundException")()
    _teardown(lambda: ggv2.delete_deployment(deploymentId=deployment_id), "ResourceNotFoundException")()
    _wait_for(
        lambda: _job_state(iot, job_id),
        lambda s: s in ("DELETION_IN_PROGRESS", "GONE"),
        f"deletion of the deployment's IoT job {job_id}",
        budget_s=45,
    )


def _executions_of(iot, thing: str, job_id: str) -> list:
    pages = iot.get_paginator("list_job_executions_for_thing").paginate(thingName=thing)
    return [s for p in pages for s in p["executionSummaries"] if s["jobId"] == job_id]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A deployment to a thing group runs as a continuous IoT job on that group, so a thing
    added to the group after the deployment is created is queued an execution of that job.

    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_CreateDeployment.html
    """
    ggv2 = ctx.client("greengrassv2")
    iot = ctx.client("iot")

    group = ctx.unique_name("sim2real-xsvc-ggtg-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing_group(thingGroupName=group), "ResourceNotFoundException"))

    late = ctx.unique_name("sim2real-xsvc-ggth-")
    iot.create_thing(thingName=late)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=late), "ResourceNotFoundException"))

    created = ggv2.create_deployment(
        targetArn=group_arn,
        deploymentName=ctx.unique_name("sim2real-xsvc-ggdep-"),
        tags={"sim2real": CHECK},
    )
    deployment_id, job_id = created["deploymentId"], created["iotJobId"]
    ctx.on_cleanup(lambda: _retire_deployment(ggv2, iot, deployment_id, job_id))
    assert _UUID.match(deployment_id), f"deploymentId is not a UUID: {deployment_id!r}"
    assert _JOB_ID.match(job_id), f"iotJobId is not an IoT job id: {job_id!r}"
    arn_head = ":".join(group_arn.split(":")[:5])
    assert created["iotJobArn"] == f"{arn_head}:job/{job_id}", (
        f"iotJobArn {created['iotJobArn']!r} is not the job {job_id!r} in the group's account and Region"
    )

    job = iot.describe_job(jobId=job_id)["job"]
    assert job["targets"] == [group_arn], (
        f"the deployment's IoT job targets {job['targets']!r}, expected only the thing group"
    )
    assert job["targetSelection"] == "CONTINUOUS", (
        f"a thing-group deployment's job has targetSelection {job['targetSelection']!r}, expected CONTINUOUS"
    )
    before = _executions_of(iot, late, job_id)
    assert before == [], f"a thing outside the group already holds executions of the job: {before!r}"

    iot.add_thing_to_thing_group(thingGroupName=group, thingName=late)
    queued = _wait_for(
        lambda: _executions_of(iot, late, job_id), bool, "an execution for the thing added to the group"
    )
    statuses = [s["jobExecutionSummary"]["status"] for s in queued]
    assert statuses == ["QUEUED"], f"the added thing's executions of the job have statuses {statuses!r}"

    execution = iot.describe_job_execution(jobId=job_id, thingName=late)["execution"]
    assert execution["status"] == "QUEUED", (
        f"DescribeJobExecution for the added thing reports {execution['status']!r}, expected QUEUED"
    )
    fetched = ggv2.get_deployment(deploymentId=deployment_id)
    assert (fetched["targetArn"], fetched["deploymentStatus"]) == (group_arn, "ACTIVE"), (
        f"GetDeployment reports target/status {(fetched['targetArn'], fetched['deploymentStatus'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

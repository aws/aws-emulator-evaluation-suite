"""cancel-deployment-cancels-backing-iot-job-and-execution."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-deployment-cancels-backing-iot-job-and-execution"
GROUP = "deployment-lifecycle"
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


def _settle(read, accept, label: str, budget_s: float = 120.0):
    """Return the first ``read()`` value ``accept`` admits; raise with the last one at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if accept(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: still {value!r} after {budget_s}s")
        time.sleep(2)


def _job_or_missing(iot, job_id: str) -> str:
    try:
        return iot.describe_job(jobId=job_id)["job"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "MISSING"
        raise


def _remove_deployment(ggv2, iot, deployment_id: str, job_id: str) -> None:
    """Delete the deployment (cancelling it first if still active); its job must then be leaving."""
    _teardown(lambda: ggv2.cancel_deployment(deploymentId=deployment_id), "ResourceNotFoundException")()
    _teardown(lambda: ggv2.delete_deployment(deploymentId=deployment_id), "ResourceNotFoundException")()
    _settle(
        lambda: _job_or_missing(iot, job_id),
        lambda s: s in ("DELETION_IN_PROGRESS", "MISSING"),
        f"IoT job {job_id} after its deployment was deleted",
        budget_s=45,
    )


def _execution_status(iot, job_id: str, thing: str):
    try:
        return iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CancelDeployment cancels the IoT job that carries the deployment, and the member thing's
    queued execution of that job is cancelled with it, while the deployment reads CANCELED.

    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_CancelDeployment.html
    """
    ggv2 = ctx.client("greengrassv2")
    iot = ctx.client("iot")

    group = ctx.unique_name("sim2real-xsvc-ggcx-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing_group(thingGroupName=group), "ResourceNotFoundException"))
    member = ctx.unique_name("sim2real-xsvc-ggcm-")
    iot.create_thing(thingName=member)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=member), "ResourceNotFoundException"))
    iot.add_thing_to_thing_group(thingGroupName=group, thingName=member)

    created = ggv2.create_deployment(
        targetArn=group_arn,
        deploymentName=ctx.unique_name("sim2real-xsvc-ggcxd-"),
        tags={"sim2real": CHECK},
    )
    deployment_id, job_id = created["deploymentId"], created["iotJobId"]
    ctx.on_cleanup(lambda: _remove_deployment(ggv2, iot, deployment_id, job_id))
    assert _UUID.match(deployment_id), f"deploymentId is not a UUID: {deployment_id!r}"
    assert _JOB_ID.match(job_id), f"iotJobId is not an IoT job id: {job_id!r}"
    arn_head = ":".join(group_arn.split(":")[:5])
    assert created["iotJobArn"] == f"{arn_head}:job/{job_id}", (
        f"iotJobArn {created['iotJobArn']!r} is not the job {job_id!r} in the group's account and Region"
    )

    _settle(lambda: _execution_status(iot, job_id, member), lambda s: s == "QUEUED",
            "the member thing's execution before cancel")

    ggv2.cancel_deployment(deploymentId=deployment_id)

    job_status = _settle(lambda: _job_or_missing(iot, job_id), lambda s: s != "IN_PROGRESS",
                         "the deployment's IoT job leaving IN_PROGRESS after CancelDeployment")
    assert job_status == "CANCELED", f"IoT job status after cancel is {job_status!r}"
    exec_status = _settle(lambda: _execution_status(iot, job_id, member),
                          lambda s: s not in ("QUEUED", "IN_PROGRESS"),
                          "the member's execution leaving QUEUED after CancelDeployment")
    assert exec_status == "CANCELED", f"member execution status after cancel is {exec_status!r}"
    deployment = ggv2.get_deployment(deploymentId=deployment_id)
    assert deployment["deploymentStatus"] == "CANCELED", (
        f"GetDeployment reports {deployment['deploymentStatus']!r} after cancel, expected CANCELED"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

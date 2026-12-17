"""delete-deployment-removes-its-iot-job."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-deployment-removes-its-iot-job"
GROUP = "deployment-jobs"
SERVICES = ["greengrassv2", "iot"]


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call`` raises; success is a failure of the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
IOT_JOB_ID = re.compile(r"[a-zA-Z0-9_-]{1,64}")


def _job_state(iot, job_id: str) -> str:
    """The IoT job's status while DescribeJob still answers it."""
    return iot.describe_job(jobId=job_id)["job"]["status"]


def _job_or_refusal(iot, job_id: str) -> tuple:
    """("status", s) while the job exists, else ("refused", code, message with the id as {jobId})."""
    try:
        return ("status", iot.describe_job(jobId=job_id)["job"]["status"])
    except ClientError as exc:
        err = exc.response["Error"]
        return ("refused", err["Code"], err["Message"].replace(job_id, "{jobId}"))


def _until(read, ok, label: str, cap_s: float = 240.0):
    end = time.monotonic() + cap_s
    while True:
        cur = read()
        if ok(cur):
            return cur
        if time.monotonic() >= end:
            raise AssertionError(f"{label} not reached in {cap_s:.0f}s; last {cur!r}")
        time.sleep(2)


def _remove(gg, dep_id: str) -> None:
    """Cancel and delete this check's deployment, tolerating only its not-found."""
    try:
        gg.cancel_deployment(deploymentId=dep_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for k in range(8):
        try:
            gg.delete_deployment(deploymentId=dep_id)
            return
        except ClientError as exc:
            c = exc.response["Error"]["Code"]
            if c == "ResourceNotFoundException":
                return
            if c != "ConflictException" or k == 7:
                raise
            time.sleep(min(2 ** k, 8))


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a canceled deployment also deletes its IoT job: DescribeJob ends in not-found,
    the deployment reads not-found, and a second delete is refused the same way.

    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_DeleteDeployment.html
    """
    gg = ctx.client("greengrassv2")
    iot = ctx.client("iot")

    group = ctx.unique_name("sim2real-xsvc-ggdel-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(lambda: iot.delete_thing_group(thingGroupName=group))

    dep = gg.create_deployment(targetArn=group_arn, deploymentName=group, tags={"sim2real": CHECK})
    dep_id, job_id = dep["deploymentId"], dep["iotJobId"]
    ctx.on_cleanup(lambda d=dep_id: _remove(gg, d))
    assert UUID.fullmatch(dep_id), f"deploymentId is not a lowercase UUID ({len(dep_id)} chars)"
    assert IOT_JOB_ID.fullmatch(job_id), (
        f"iotJobId does not match the IoT JobId pattern ({len(job_id)} chars)"
    )
    assert dep["iotJobArn"] == group_arn.split(":thinggroup/")[0] + f":job/{job_id}", (
        "iotJobArn does not name iotJobId in the thing group's partition, Region and account"
    )

    _until(lambda: _job_state(iot, job_id), lambda s: s == "IN_PROGRESS", "IoT job IN_PROGRESS")
    gg.cancel_deployment(deploymentId=dep_id)
    _until(lambda: _job_state(iot, job_id), lambda s: s == "CANCELED", "IoT job CANCELED")
    _until(
        lambda: gg.get_deployment(deploymentId=dep_id)["deploymentStatus"],
        lambda s: s == "CANCELED",
        "deployment CANCELED",
    )

    gg.delete_deployment(deploymentId=dep_id)

    # The job may read CANCELED or DELETION_IN_PROGRESS for a while; any other answer ends the wait.
    final = _until(
        lambda: _job_or_refusal(iot, job_id),
        lambda r: r not in (("status", "CANCELED"), ("status", "DELETION_IN_PROGRESS")),
        "IoT job leaving CANCELED after DeleteDeployment",
    )
    assert final == ("refused", "ResourceNotFoundException", "Job {jobId} cannot be found."), (
        f"DescribeJob on the deleted deployment's job answered {final!r}"
    )
    code, msg = _refusal(lambda: gg.get_deployment(deploymentId=dep_id))
    assert (code, msg) == ("ResourceNotFoundException", "Deployment not found"), (
        f"GetDeployment after DeleteDeployment answered {(code, msg)!r}"
    )
    code, msg = _refusal(lambda: gg.delete_deployment(deploymentId=dep_id))
    assert (code, msg) == ("ResourceNotFoundException", "Deployment not found"), (
        f"a second DeleteDeployment answered {(code, msg)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

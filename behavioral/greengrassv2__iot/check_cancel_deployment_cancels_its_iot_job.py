"""cancel-deployment-cancels-its-iot-job."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-deployment-cancels-its-iot-job"
GROUP = "deployment-jobs"
SERVICES = ["greengrassv2", "iot"]


def _settle(read, accept, label: str, limit_s: float = 120.0):
    """Poll ``read`` until ``accept`` holds on its value, raising with the last value on timeout."""
    stop = time.monotonic() + limit_s
    while True:
        seen = read()
        if accept(seen):
            return seen
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: still {seen!r} after {limit_s:.0f}s")
        time.sleep(2)


def _ids_well_formed(made: dict, group_arn: str) -> None:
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


def _drop_deployment(gg, dep_id: str) -> None:
    """Cancel, then delete, one deployment of this check; not-found means already gone."""
    try:
        gg.cancel_deployment(deploymentId=dep_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for n in range(8):
        try:
            gg.delete_deployment(deploymentId=dep_id)
            return
        except ClientError as exc:
            err = exc.response["Error"]["Code"]
            if err == "ResourceNotFoundException":
                return
            if err != "ConflictException" or n == 7:
                raise
            time.sleep(min(2 ** n, 8))


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CancelDeployment cancels the IoT job that rolls the deployment out: the job reads CANCELED
    and leaves the group's IN_PROGRESS jobs, while a fresh deployment there gets a live job.

    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_CancelDeployment.html
    """
    gg = ctx.client("greengrassv2")
    iot = ctx.client("iot")

    group = ctx.unique_name("sim2real-xsvc-ggcan-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(lambda: iot.delete_thing_group(thingGroupName=group))

    made = gg.create_deployment(targetArn=group_arn, deploymentName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda d=made["deploymentId"]: _drop_deployment(gg, d))
    _ids_well_formed(made, group_arn)
    job_id = made["iotJobId"]

    _settle(lambda: iot.describe_job(jobId=job_id)["job"]["status"],
            lambda s: s == "IN_PROGRESS", "IoT job of the new deployment")

    gg.cancel_deployment(deploymentId=made["deploymentId"])

    dep_status = _settle(
        lambda: gg.get_deployment(deploymentId=made["deploymentId"])["deploymentStatus"],
        lambda s: s != "ACTIVE", "deployment leaving ACTIVE after CancelDeployment",
    )
    assert dep_status == "CANCELED", f"deployment reads {dep_status!r}"

    job = _settle(lambda: iot.describe_job(jobId=job_id)["job"],
                  lambda j: j["status"] != "IN_PROGRESS", "IoT job leaving IN_PROGRESS")
    assert job["status"] == "CANCELED", f"IoT job of the canceled deployment reads {job['status']!r}"
    assert job["targets"] == [group_arn], f"canceled job targets {job['targets']!r}"

    def live_ids():
        pages = iot.get_paginator("list_jobs").paginate(thingGroupName=group, status="IN_PROGRESS")
        return {j["jobId"] for p in pages for j in p["jobs"]}

    _settle(live_ids, lambda ids: job_id not in ids, "group's IN_PROGRESS jobs after the cancel")

    # The target stays usable: a new deployment there gets a job that runs.
    again = gg.create_deployment(
        targetArn=group_arn, deploymentName=f"{group}-b", tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(lambda d=again["deploymentId"]: _drop_deployment(gg, d))
    _ids_well_formed(again, group_arn)
    assert again["iotJobId"] != job_id, "the new deployment reused the canceled job's id"
    live = _settle(live_ids, lambda ids: again["iotJobId"] in ids,
                   "group's IN_PROGRESS jobs naming the new deployment's job")
    assert job_id not in live, "the canceled job came back IN_PROGRESS"
    after = iot.describe_job(jobId=job_id)["job"]["status"]
    assert after == "CANCELED", f"canceled job now reads {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

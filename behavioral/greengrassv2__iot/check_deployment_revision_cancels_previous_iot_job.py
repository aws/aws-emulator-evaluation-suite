"""deployment-revision-cancels-previous-iot-job."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-revision-cancels-previous-iot-job"
GROUP = "deployment-jobs"
SERVICES = ["greengrassv2", "iot"]


def _swallow_missing(undo, *missing):
    """Run ``undo``; only the listed not-found codes are taken as already gone."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _settle(read, ok, budget_s, label):
    """Poll ``read`` every 2 s until ``ok`` holds; raise with the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{label} never settled; last read {value!r} after {budget_s:.0f}s")
        time.sleep(2)


def _end_deployment(gg, deployment_id):
    """Cancel the deployment if still ACTIVE, wait until it is not, then delete it."""
    try:
        status = gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if status == "ACTIVE":
        gg.cancel_deployment(deploymentId=deployment_id)
        _settle(lambda: gg.get_deployment(deploymentId=deployment_id)["deploymentStatus"],
                lambda s: s != "ACTIVE", 60, f"cancel of {deployment_id}")
    _swallow_missing(lambda: gg.delete_deployment(deploymentId=deployment_id),
                     "ResourceNotFoundException")()


def _job_status(iot, job_id):
    return iot.describe_job(jobId=job_id)["job"]["status"]


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """While a deployment is active its IoT job is IN_PROGRESS; a new revision for the same target
    makes the previous revision INACTIVE and its IoT job CANCELED, and the new job IN_PROGRESS.

    Reference: https://docs.aws.amazon.com/greengrass/v2/developerguide/check-deployment-status.html
    """
    iot = ctx.client("iot")
    gg = ctx.client("greengrassv2")

    group = ctx.unique_name("sim2real-xsvc-rev-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}])["thingGroupArn"]
    ctx.on_cleanup(_swallow_missing(lambda: iot.delete_thing_group(thingGroupName=group),
                                    "ResourceNotFoundException"))

    first = gg.create_deployment(targetArn=group_arn, deploymentName=f"{group}-r1",
                                 components={}, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda d=first["deploymentId"]: _end_deployment(gg, d))

    first_job = _settle(lambda: _job_status(iot, first["iotJobId"]),
                        lambda s: s == "IN_PROGRESS", 60, "first revision's IoT job")
    assert first_job == "IN_PROGRESS", f"first job status {first_job!r}"
    first_dep = gg.get_deployment(deploymentId=first["deploymentId"])
    assert (first_dep["deploymentStatus"], first_dep["isLatestForTarget"]) == ("ACTIVE", True), (
        "first revision before any other: status/latest = "
        f"{(first_dep['deploymentStatus'], first_dep['isLatestForTarget'])!r}, expected ('ACTIVE', True)")

    second = gg.create_deployment(targetArn=group_arn, deploymentName=f"{group}-r2",
                                  components={}, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda d=second["deploymentId"]: _end_deployment(gg, d))
    assert second["iotJobId"] != first["iotJobId"], (
        "a new revision reused the previous revision's IoT job id")

    old_job = _settle(lambda: _job_status(iot, first["iotJobId"]),
                      lambda s: s == "CANCELED", 120,
                      "superseded revision's IoT job")
    assert old_job == "CANCELED", (
        f"the superseded revision's IoT job ended {old_job!r}, expected 'CANCELED'")

    new_job = _settle(lambda: _job_status(iot, second["iotJobId"]),
                      lambda s: s == "IN_PROGRESS", 60, "new revision's IoT job")
    assert new_job == "IN_PROGRESS", f"new job status {new_job!r}"

    old_dep = _settle(lambda: gg.get_deployment(deploymentId=first["deploymentId"]),
                      lambda d: d["deploymentStatus"] == "INACTIVE", 60, "superseded deployment")
    assert (old_dep["deploymentStatus"], old_dep["isLatestForTarget"]) == ("INACTIVE", False), (
        "superseded revision status/latest = "
        f"{(old_dep['deploymentStatus'], old_dep['isLatestForTarget'])!r}, expected ('INACTIVE', False)")
    new_dep = gg.get_deployment(deploymentId=second["deploymentId"])
    assert (new_dep["deploymentStatus"], new_dep["isLatestForTarget"]) == ("ACTIVE", True), (
        "new revision status/latest = "
        f"{(new_dep['deploymentStatus'], new_dep['isLatestForTarget'])!r}, expected ('ACTIVE', True)")

    latest = [d["deploymentId"]
              for page in gg.get_paginator("list_deployments").paginate(
                  targetArn=group_arn, historyFilter="LATEST_ONLY")
              for d in page["deployments"]]
    assert latest == [second["deploymentId"]], (
        f"LATEST_ONLY for the target lists {len(latest)} deployment(s); "
        f"new revision present={second['deploymentId'] in latest}, "
        f"old revision present={first['deploymentId'] in latest}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

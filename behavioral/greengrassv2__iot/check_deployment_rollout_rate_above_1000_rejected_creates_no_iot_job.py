"""deployment-rollout-rate-above-1000-rejected-creates-no-iot-job."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-rollout-rate-above-1000-rejected-creates-no-iot-job"
GROUP = "deployment-jobs"
SERVICES = ["greengrassv2", "iot"]


def _job_config(per_minute: int) -> dict:
    return {
        "jobExecutionsRolloutConfig": {"maximumPerMinute": per_minute},
        "timeoutConfig": {"inProgressTimeoutInMinutes": 45},
    }


def _rejection(fn) -> tuple:
    """Code and message ``fn`` is refused with; raises if ``fn`` succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected the request to be refused, got {answer!r}")


def _poll(read, stop_when, label: str, window_s: float = 120.0):
    cutoff = time.monotonic() + window_s
    while True:
        val = read()
        if stop_when(val):
            return val
        if time.monotonic() >= cutoff:
            raise AssertionError(f"{label}: gave {val!r} for {window_s:.0f}s")
        time.sleep(2)


def _ids_have_their_formats(made: dict, group_arn: str) -> None:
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


def _undeploy(gg, dep: str) -> None:
    """Cancel then delete one deployment this check made; only not-found is tolerated."""
    try:
        gg.cancel_deployment(deploymentId=dep)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for tries in range(8):
        try:
            gg.delete_deployment(deploymentId=dep)
            return
        except ClientError as exc:
            why = exc.response["Error"]["Code"]
            if why == "ResourceNotFoundException":
                return
            if why != "ConflictException" or tries == 7:
                raise
            time.sleep(min(2 ** tries, 8))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A deployment rolling out to more than 1000 things a minute is refused and leaves its group
    with no IoT job; at 1000 the IoT job carries the rollout rate and the in-progress timeout.
    """
    gg = ctx.client("greengrassv2")
    iot = ctx.client("iot")

    group = ctx.unique_name("sim2real-xsvc-ggrate-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(lambda: iot.delete_thing_group(thingGroupName=group))

    def jobs_on_group():
        return {j["jobId"] for p in iot.get_paginator("list_jobs").paginate(thingGroupName=group)
                for j in p["jobs"]}

    def deployments_on_group():
        return [d["deploymentId"]
                for p in gg.get_paginator("list_deployments").paginate(
                    targetArn=group_arn, historyFilter="ALL")
                for d in p["deployments"]]

    code, msg = _rejection(lambda: gg.create_deployment(
        targetArn=group_arn, deploymentName=group, iotJobConfiguration=_job_config(1001),
        tags={"sim2real": CHECK},
    ))
    assert (code, msg) == ("ValidationException", (
        "1 validation error detected: Value '1001' at "
        "'iotJobConfiguration.jobExecutionsRolloutConfig.maximumPerMinute' "
        "failed to satisfy constraint: Member must have value less than or equal to 1000"
    )), (
        f"CreateDeployment with maximumPerMinute 1001 answered {(code, msg)!r}"
    )
    ok = gg.create_deployment(
        targetArn=group_arn, deploymentName=group, iotJobConfiguration=_job_config(1000),
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda d=ok["deploymentId"]: _undeploy(gg, d))
    _ids_have_their_formats(ok, group_arn)
    job = _poll(lambda: iot.describe_job(jobId=ok["iotJobId"])["job"],
                lambda j: j["status"] == "IN_PROGRESS", "IoT job of the accepted deployment")
    rate = job["jobExecutionsRolloutConfig"]["maximumPerMinute"]
    assert rate == 1000, f"IoT job rollout maximumPerMinute is {rate!r}, expected 1000"
    timeout = job["timeoutConfig"]["inProgressTimeoutInMinutes"]
    assert timeout == 45, f"IoT job inProgressTimeoutInMinutes is {timeout!r}, expected 45"
    # The accepted deployment lists first; only then is the refused one's absence meaningful.
    seen = _poll(jobs_on_group, lambda ids: ok["iotJobId"] in ids, "group's IoT jobs")
    assert seen == {ok["iotJobId"]}, (
        f"group lists {len(seen)} IoT jobs, expected only the accepted deployment's"
    )
    deps = _poll(deployments_on_group, lambda ds: ok["deploymentId"] in ds, "group's deployments")
    assert deps == [ok["deploymentId"]], (
        f"group lists {len(deps)} deployments, expected only the accepted one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

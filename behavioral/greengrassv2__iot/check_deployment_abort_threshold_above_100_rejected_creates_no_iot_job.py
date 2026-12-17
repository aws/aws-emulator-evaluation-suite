"""deployment-abort-threshold-above-100-rejected-creates-no-iot-job."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-abort-threshold-above-100-rejected-creates-no-iot-job"
GROUP = "deployment-jobs"
SERVICES = ["greengrassv2", "iot"]


def _abort(threshold: float) -> dict:
    return {
        "abortConfig": {
            "criteriaList": [
                {
                    "failureType": "FAILED",
                    "action": "CANCEL",
                    "thresholdPercentage": threshold,
                    "minNumberOfExecutedThings": 3,
                }
            ]
        }
    }


def _code_and_text(call) -> tuple:
    """(Error.Code, Error.Message) of the refusal; an accepted call fails the check."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, response {out!r}")


def _await(read, good, label: str, span_s: float = 120.0):
    limit = time.monotonic() + span_s
    while True:
        now = read()
        if good(now):
            return now
        if time.monotonic() >= limit:
            raise AssertionError(f"{label}: last read {now!r} after {span_s:.0f}s")
        time.sleep(2)


def _assert_id_shapes(made: dict, group_arn: str) -> None:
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


def _tear(gg, deployment_id: str) -> None:
    """Cancel and delete one deployment of this check; not-found means it is gone."""
    try:
        gg.cancel_deployment(deploymentId=deployment_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    for i in range(8):
        try:
            gg.delete_deployment(deploymentId=deployment_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException" or i == 7:
                raise
            time.sleep(min(2 ** i, 8))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A deployment whose IoT job abort threshold exceeds 100 percent is refused and no IoT job
    exists for its group; at 100 the deployment is created and its job carries that criterion.
    """
    gg = ctx.client("greengrassv2")
    iot = ctx.client("iot")

    group = ctx.unique_name("sim2real-xsvc-ggabt-")
    group_arn = iot.create_thing_group(
        thingGroupName=group, tags=[{"Key": "sim2real", "Value": CHECK}]
    )["thingGroupArn"]
    ctx.on_cleanup(lambda: iot.delete_thing_group(thingGroupName=group))

    def group_jobs():
        pages = iot.get_paginator("list_jobs").paginate(thingGroupName=group)
        return {j["jobId"] for p in pages for j in p["jobs"]}

    def group_deployments():
        pages = gg.get_paginator("list_deployments").paginate(targetArn=group_arn, historyFilter="ALL")
        return [d["deploymentId"] for p in pages for d in p["deployments"]]

    code, text = _code_and_text(lambda: gg.create_deployment(
        targetArn=group_arn, deploymentName=group, iotJobConfiguration=_abort(101.0),
        tags={"sim2real": CHECK},
    ))
    assert (code, text) == ("ValidationException", (
        "1 validation error detected: Value '101.0' at "
        "'iotJobConfiguration.abortConfig.criteriaList.1.member.thresholdPercentage' "
        "failed to satisfy constraint: Member must have value less than or equal to 100"
    )), (
        f"CreateDeployment with thresholdPercentage 101 answered {(code, text)!r}"
    )
    made = gg.create_deployment(
        targetArn=group_arn, deploymentName=group, iotJobConfiguration=_abort(100.0),
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda d=made["deploymentId"]: _tear(gg, d))
    _assert_id_shapes(made, group_arn)
    job = _await(lambda: iot.describe_job(jobId=made["iotJobId"])["job"],
                 lambda j: j["status"] == "IN_PROGRESS", "IoT job of the accepted deployment")
    criteria = job["abortConfig"]["criteriaList"]
    assert criteria == [{"failureType": "FAILED", "action": "CANCEL", "thresholdPercentage": 100.0,
                         "minNumberOfExecutedThings": 3}], (
        f"IoT job abort criteria {criteria!r} do not match the deployment's"
    )
    # Once the accepted deployment and its job list, the refused request must have left neither.
    listed = _await(group_jobs, lambda ids: made["iotJobId"] in ids, "group's IoT jobs")
    assert listed == {made["iotJobId"]}, (
        f"group lists {len(listed)} IoT jobs, expected only the accepted deployment's"
    )
    deps = _await(group_deployments, lambda ds: made["deploymentId"] in ds, "group's deployments")
    assert deps == [made["deploymentId"]], (
        f"group lists {len(deps)} deployments, expected only the accepted one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

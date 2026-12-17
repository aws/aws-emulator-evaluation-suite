"""device-update-after-forced-job-delete-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "device-update-after-forced-job-delete-rejected"
GROUP = "job-deletion"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until_gone(iot, job_id: str, budget_s: float = 180.0) -> None:
    """Poll DescribeJob until the job no longer resolves."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            iot.describe_job(jobId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"job {job_id} still resolves {budget_s:.0f} s after its delete")
        time.sleep(2)


def _purge_job(iot, job_id: str) -> None:
    """Force-delete a job and wait until it is gone."""
    try:
        iot.delete_job(jobId=job_id, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until_gone(iot, job_id, 120.0)


def _await_queued(iot, job_id: str, thing: str, budget_s: float = 60.0) -> None:
    """Poll until the thing's execution of ``job_id`` exists and reads QUEUED."""
    deadline = time.monotonic() + budget_s
    status = None
    while True:
        try:
            status = iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if status == "QUEUED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"execution of {job_id} on {thing} read {status!r}, never QUEUED")
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A forced DeleteJob of an IN_PROGRESS job leaves the device unable to report on it,
    while the device's twin execution of another job on the same thing still completes.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_DeleteJob.html
    """
    iot = ctx.client("iot")
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    device = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(host))

    thing = ctx.unique_name("sim2real-behav-fdel-thing-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    doomed = ctx.unique_name("sim2real-behav-fdel-doomed-")
    twin = ctx.unique_name("sim2real-behav-fdel-twin-")
    for job_id in (doomed, twin):
        iot.create_job(
            jobId=job_id,
            targets=[thing_arn],
            document=json.dumps({"action": "calibrate", "job": job_id}),
            targetSelection="SNAPSHOT",
            tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(lambda j=job_id: _purge_job(iot, j))
    for job_id in (doomed, twin):
        _await_queued(iot, job_id, thing)

    # Positive control: the device takes both executions IN_PROGRESS.
    for job_id in (doomed, twin):
        upd = device.update_job_execution(
            jobId=job_id, thingName=thing, status="IN_PROGRESS", includeJobExecutionState=True
        )
        state = upd.get("executionState", {}).get("status")
        assert state == "IN_PROGRESS", f"the device moved {job_id} to {state!r}, expected IN_PROGRESS"

    iot.delete_job(jobId=doomed, force=True)
    _until_gone(iot, doomed)

    got = _refusal(lambda: device.update_job_execution(jobId=doomed, thingName=thing, status="SUCCEEDED"))
    want = ("ResourceNotFoundException", f"Job {doomed} not found for {thing}")
    assert got == want, f"the device's report on the deleted job answered {got!r}, expected {want!r}"

    # The refused report recreated nothing: the job and its execution stay gone.
    got = _refusal(lambda: iot.describe_job(jobId=doomed))
    want = ("ResourceNotFoundException", f"Job {doomed} cannot be found.")
    assert got == want, f"DescribeJob of the deleted job after the device's report answered {got!r}, expected {want!r}"
    pending = device.get_pending_job_executions(thingName=thing)
    held = [e["jobId"] for e in pending.get("inProgressJobs", [])]
    assert held == [twin], f"the device's in-progress jobs are {held!r}, expected only the twin {twin!r}"

    # The twin on the same thing and device still completes.
    done = device.update_job_execution(
        jobId=twin, thingName=thing, status="SUCCEEDED", includeJobExecutionState=True
    )
    state = done.get("executionState", {}).get("status")
    assert state == "SUCCEEDED", f"the twin's report moved it to {state!r}, expected SUCCEEDED"
    final = iot.describe_job_execution(jobId=twin, thingName=thing)["execution"]["status"]
    assert final == "SUCCEEDED", f"the twin's execution reads {final!r} on the control plane, expected SUCCEEDED"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""scheduled-job-withheld-from-device-and-delete-without-force-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scheduled-job-withheld-from-device-and-delete-without-force-rejected"
GROUP = "job-scheduling"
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


def _gone(iot, job_id: str, budget_s: float = 180.0):
    """Poll DescribeJob until it refuses; return that (code, message)."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            iot.describe_job(jobId=job_id)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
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
    deadline = time.monotonic() + 120
    while True:
        try:
            iot.describe_job(jobId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"job {job_id} still resolves 120 s after its forced delete")
        time.sleep(2)


def _job_status(iot, job_id: str, want: str, budget_s: float = 60.0) -> dict:
    """Poll DescribeJob until the job reports ``want``; return the job."""
    deadline = time.monotonic() + budget_s
    while True:
        job = iot.describe_job(jobId=job_id)["job"]
        if job["status"] == want:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"job {job_id} stayed {job['status']!r}, never {want!r}")
        time.sleep(2)


def _queued_jobs(device, thing: str, want: str, budget_s: float = 60.0) -> list[str]:
    """Poll the device's pending executions until ``want`` is queued; return every queued job id."""
    deadline = time.monotonic() + budget_s
    while True:
        queued = [e["jobId"] for e in device.get_pending_job_executions(thingName=thing).get("queuedJobs", [])]
        if want in queued:
            return queued
        if time.monotonic() > deadline:
            raise AssertionError(f"the device's queued jobs stayed {queued!r}, never including {want!r}")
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
    """A job scheduled a day ahead stays SCHEDULED with no execution for the device, and DeleteJob
    without force refuses it; once canceled, the same DeleteJob succeeds.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/jobs-configurations-details.html
    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_DeleteJob.html
    """
    iot = ctx.client("iot")
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    device = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(host))

    thing = ctx.unique_name("sim2real-behav-sched-thing-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    start = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M")
    later = ctx.unique_name("sim2real-behav-sched-later-")
    now = ctx.unique_name("sim2real-behav-sched-now-")
    for job_id, extra in ((later, {"schedulingConfig": {"startTime": start}}), (now, {})):
        iot.create_job(
            jobId=job_id,
            targets=[thing_arn],
            document=json.dumps({"action": "reboot", "job": job_id}),
            targetSelection="SNAPSHOT",
            tags=[{"Key": "sim2real", "Value": CHECK}],
            **extra,
        )
        ctx.on_cleanup(lambda j=job_id: _purge_job(iot, j))

    # Control: the unscheduled job reaches the device on the same thing.
    queued = _queued_jobs(device, thing, now)
    assert queued == [now], f"the device's queued jobs are {queued!r}; the scheduled job must not be among them"

    scheduled = _job_status(iot, later, "SCHEDULED")
    assert scheduled["schedulingConfig"]["startTime"] == start, (
        f"the scheduled job's startTime reads {scheduled['schedulingConfig']!r}, expected {start!r}"
    )
    no_execution = (
        "ResourceNotFoundException",
        f"Job execution for thing {thing} cannot be found within job {later}.",
    )
    got = _refusal(lambda: iot.describe_job_execution(jobId=later, thingName=thing))
    assert got == no_execution, f"the scheduled job's execution read {got!r}, expected {no_execution!r}"

    got = _refusal(lambda: iot.delete_job(jobId=later))
    want = (
        "InvalidStateTransitionException",
        f"Job {later} in status SCHEDULED cannot be deleted without force flag.",
    )
    assert got == want, f"DeleteJob without force of the scheduled job answered {got!r}, expected {want!r}"
    kept = iot.describe_job(jobId=later)["job"]
    assert kept["status"] == "SCHEDULED", f"the refused delete left the job {kept['status']!r}, expected SCHEDULED"

    # Restore: a canceled job is terminal, so the identical DeleteJob is accepted.
    iot.cancel_job(jobId=later)
    _job_status(iot, later, "CANCELED")
    got = _refusal(lambda: iot.describe_job_execution(jobId=later, thingName=thing))
    assert got == no_execution, f"the canceled scheduled job's execution read {got!r}, expected {no_execution!r}"
    iot.delete_job(jobId=later)
    got = _gone(iot, later)
    want = ("ResourceNotFoundException", f"Job {later} cannot be found.")
    assert got == want, f"DescribeJob after the accepted delete answered {got!r}, expected {want!r}"

    still = iot.describe_job_execution(jobId=now, thingName=thing)["execution"]["status"]
    assert still == "QUEUED", f"the control job's execution reads {still!r} after the other job's delete, expected QUEUED"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

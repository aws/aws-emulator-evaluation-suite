"""completed-job-delete-drains-executions-and-frees-job-id."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "completed-job-delete-drains-executions-and-frees-job-id"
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


def _remove_job(iot, job_id: str) -> None:
    """Force-delete the job and wait until DescribeJob no longer resolves it."""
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


def _job_status(iot, job_id: str, want: str, budget_s: float = 120.0) -> None:
    """Poll DescribeJob until the job reports ``want``."""
    deadline = time.monotonic() + budget_s
    while True:
        status = iot.describe_job(jobId=job_id)["job"]["status"]
        if status == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"job {job_id} stayed {status!r}, never {want!r} in {budget_s:.0f} s")
        time.sleep(2)


def _execution_status(iot, job_id: str, thing: str, want: str, budget_s: float = 60.0) -> None:
    """Poll DescribeJobExecution until the thing's execution of the job reports ``want``."""
    deadline = time.monotonic() + budget_s
    status = None
    while True:
        try:
            status = iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if status == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"execution of {job_id} on {thing} stayed {status!r}, never {want!r}")
        time.sleep(2)


def _thing_job_ids(iot, thing: str) -> set[str]:
    """Every job id ListJobExecutionsForThing returns for ``thing``, all pages."""
    ids: set[str] = set()
    token = None
    while True:
        kwargs = {"thingName": thing}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_job_executions_for_thing(**kwargs)
        ids |= {e["jobId"] for e in page.get("executionSummaries", [])}
        token = page.get("nextToken")
        if not token:
            return ids


@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """Deleting a COMPLETED job without force reads only DELETION_IN_PROGRESS until it is gone,
    takes its executions with it, and then lets a new job reuse the same job id.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_DeleteJob.html
    """
    iot = ctx.client("iot")
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    device = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(host))

    thing = ctx.unique_name("sim2real-behav-jobdrain-thing-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    job_id = ctx.unique_name("sim2real-behav-jobdrain-")
    first_doc = {"action": "rotate-log", "round": 1}
    iot.create_job(
        jobId=job_id,
        targets=[thing_arn],
        document=json.dumps(first_doc),
        targetSelection="SNAPSHOT",
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_job(iot, job_id))

    _execution_status(iot, job_id, thing, "QUEUED")
    # The device runs its one execution to SUCCEEDED, which completes the snapshot job.
    started = device.start_next_pending_job_execution(thingName=thing)
    assert started.get("execution", {}).get("jobId") == job_id, (
        f"the device's next pending execution was {started.get('execution')!r}, expected job {job_id!r}"
    )
    device.update_job_execution(jobId=job_id, thingName=thing, status="SUCCEEDED")
    _job_status(iot, job_id, "COMPLETED")

    iot.delete_job(jobId=job_id)

    # Every read after the delete is the deletion state or not-found, never the old status.
    expected_gone = ("ResourceNotFoundException", f"Job {job_id} cannot be found.")
    seen: list[str] = []
    deadline = time.monotonic() + 180
    while True:
        try:
            status = iot.describe_job(jobId=job_id)["job"]["status"]
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
            assert got == expected_gone, f"DescribeJob after the delete answered {got!r}, expected {expected_gone!r}"
            break
        seen.append(status)
        assert status == "DELETION_IN_PROGRESS", (
            f"a deleted job read as {status!r}; only DELETION_IN_PROGRESS may show before it is gone (saw {seen!r})"
        )
        if time.monotonic() > deadline:
            raise AssertionError(f"job still resolved 180 s after DeleteJob, statuses seen {seen!r}")
        time.sleep(2)

    # The execution went with the job: neither the control plane nor the device reads it.
    got = _refusal(lambda: iot.describe_job_execution(jobId=job_id, thingName=thing))
    want = (
        "ResourceNotFoundException",
        f"Job execution cannot be found as the Job {job_id} does not exist.",
    )
    assert got == want, f"DescribeJobExecution of the deleted job's execution answered {got!r}, expected {want!r}"
    got = _refusal(lambda: device.describe_job_execution(jobId=job_id, thingName=thing))
    want = ("ResourceNotFoundException", f"Job {job_id} not found for {thing}")
    assert got == want, f"the device's read of the deleted job's execution answered {got!r}, expected {want!r}"
    deadline = time.monotonic() + 60
    while job_id in (listed := _thing_job_ids(iot, thing)):
        if time.monotonic() > deadline:
            raise AssertionError(f"ListJobExecutionsForThing still lists the deleted job: {sorted(listed)!r}")
        time.sleep(2)

    # Once deletion completed, the job id is free for a new job with its own document.
    second_doc = {"action": "rotate-log", "round": 2}
    iot.create_job(
        jobId=job_id,
        targets=[thing_arn],
        document=json.dumps(second_doc),
        targetSelection="SNAPSHOT",
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    _execution_status(iot, job_id, thing, "QUEUED")
    reborn = iot.describe_job(jobId=job_id)["job"]
    assert reborn["status"] == "IN_PROGRESS", f"the reused job id reads {reborn['status']!r}, expected IN_PROGRESS"
    pending = device.get_pending_job_executions(thingName=thing)
    queued = [e["jobId"] for e in pending.get("queuedJobs", [])]
    assert queued == [job_id], f"the device's queued jobs are {queued!r}, expected only the new {job_id!r}"
    fetched = json.loads(device.describe_job_execution(
        jobId=job_id, thingName=thing, includeJobDocument=True
    )["execution"]["jobDocument"])
    assert fetched == second_doc, f"the reused job id serves document {fetched!r}, expected {second_doc!r}"
    execution = iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]
    assert execution["status"] == "QUEUED", (
        f"the new job's execution reads {execution['status']!r}; the old SUCCEEDED one must not carry over"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

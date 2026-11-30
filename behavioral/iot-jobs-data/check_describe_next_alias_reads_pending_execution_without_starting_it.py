"""describe-next-alias-reads-pending-execution-without-starting-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError, EndpointConnectionError

from behavioral_harness import tags

CHECK = "describe-next-alias-reads-pending-execution-without-starting-it"
GROUP = "next-pending-read"
SERVICES = ["iot-jobs-data"]

_SETTLE_S = 120.0
_NEXT = "$next"


def _device_plane(ctx):
    """The iot control client and an iot-jobs-data client on the account's Data-ATS host."""
    iot = ctx.client("iot")
    address = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    return iot, ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(address))


def _until(read, done, what):
    """read() until done(value) holds; CreateJob returns before the execution is readable."""
    deadline = time.monotonic() + _SETTLE_S
    seen = None
    while True:
        try:
            seen = read()
            if done(seen):
                return seen
        except (ClientError, EndpointConnectionError) as exc:
            seen = exc
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {_SETTLE_S}s; last read {seen!r}")
        time.sleep(2)


def _drop_job(iot, job_id):
    """Force-delete the job, executions included; an already-absent job is fine."""
    try:
        iot.delete_job(jobId=job_id, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _queue_job(ctx, iot, plane, device, device_arn, label):
    """Create a job for the device and wait until its execution reads QUEUED."""
    job_id = ctx.unique_name(f"sim2real-behav-jdnx-{label}-")
    iot.create_job(
        jobId=job_id, targets=[device_arn], document=json.dumps({"step": label}),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_job(iot, job_id))
    _until(
        lambda: plane.describe_job_execution(thingName=device, jobId=job_id)["execution"],
        lambda execution: execution["status"] == "QUEUED",
        f"the execution of {job_id} reading QUEUED",
    )
    return job_id


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """DescribeJobExecution with jobId $next reads the execution StartNext would pick (oldest QUEUED,
    and an IN_PROGRESS one ahead of it) with its job document, and never starts it.
    """
    iot, plane = _device_plane(ctx)

    device = ctx.unique_name("sim2real-behav-jdnx-dev-")
    iot.create_thing(thingName=device)
    ctx.on_cleanup(lambda: iot.delete_thing(thingName=device))
    device_arn = iot.describe_thing(thingName=device)["thingArn"]

    first = _queue_job(ctx, iot, plane, device, device_arn, "first")
    second = _queue_job(ctx, iot, plane, device, device_arn, "second")

    for _ in range(3):
        peek = plane.describe_job_execution(thingName=device, jobId=_NEXT)["execution"]
        assert (peek["jobId"], peek["status"], peek["versionNumber"]) == (first, "QUEUED", 1), (
            f"$next must read the older queued job {first} unchanged at version 1, got "
            f"{(peek.get('jobId'), peek.get('status'), peek.get('versionNumber'))!r}"
        )
    assert json.loads(peek["jobDocument"]) == {"step": "first"}, (
        f"$next must carry the picked job's document, got {peek.get('jobDocument')!r}"
    )

    pending = plane.get_pending_job_executions(thingName=device)
    assert pending.get("inProgressJobs", []) == [], (
        f"reading $next must start nothing, got inProgressJobs {pending.get('inProgressJobs')!r}"
    )
    assert {j["jobId"] for j in pending.get("queuedJobs", [])} == {first, second}, (
        f"both jobs must still be queued, got {pending.get('queuedJobs')!r}"
    )

    plane.update_job_execution(thingName=device, jobId=second, status="IN_PROGRESS")
    ahead = plane.describe_job_execution(
        thingName=device, jobId=_NEXT, includeJobDocument=False
    )["execution"]
    assert (ahead["jobId"], ahead["status"]) == (second, "IN_PROGRESS"), (
        f"an IN_PROGRESS execution comes before an older QUEUED one; $next read "
        f"{(ahead.get('jobId'), ahead.get('status'))!r}, expected {(second, 'IN_PROGRESS')!r}"
    )
    assert "jobDocument" not in ahead, (
        f"includeJobDocument=false must omit the document, got {ahead.get('jobDocument')!r}"
    )

    started = plane.start_next_pending_job_execution(thingName=device)["execution"]
    assert started["jobId"] == second, (
        f"StartNext must pick the execution $next read, {second}; it picked {started.get('jobId')!r}"
    )

    plane.update_job_execution(thingName=device, jobId=second, status="SUCCEEDED")
    after = plane.describe_job_execution(thingName=device, jobId=_NEXT)["execution"]
    assert (after["jobId"], after["status"]) == (first, "QUEUED"), (
        f"once {second} is terminal, $next must fall back to {first} QUEUED; got "
        f"{(after.get('jobId'), after.get('status'))!r}"
    )
    original = plane.describe_job_execution(thingName=device, jobId=first)["execution"]
    assert original["versionNumber"] == 1, (
        f"no $next read may advance {first}; its version is {original['versionNumber']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

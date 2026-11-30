"""start-next-step-timeout-out-of-range-rejected-execution-stays-queued."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError, EndpointConnectionError

from behavioral_harness import tags

CHECK = "start-next-step-timeout-out-of-range-rejected-execution-stays-queued"
GROUP = "start-next-validation"
SERVICES = ["iot-jobs-data"]

_SETTLE_S = 120.0
_MAX_STEP_MINUTES = 10080


def _device_plane(ctx):
    """The iot control client and an iot-jobs-data client on the account's Data-ATS host."""
    iot = ctx.client("iot")
    address = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    return iot, ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(address))


def _refusal(call):
    """(code, HTTP status, message) of the error call() raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return error.get("Code"), status, error.get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded with {answer!r}")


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


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartNextPendingJobExecution refuses stepTimeoutInMinutes 0 and 10081 with 400
    InvalidRequestException naming the value, leaving the execution QUEUED at version 1, and the
    ceiling 10080 starts it IN_PROGRESS with a step timer no longer than 10080 minutes.
    """
    iot, plane = _device_plane(ctx)

    device = ctx.unique_name("sim2real-behav-jdst-dev-")
    iot.create_thing(thingName=device)
    ctx.on_cleanup(lambda: iot.delete_thing(thingName=device))
    device_arn = iot.describe_thing(thingName=device)["thingArn"]

    job_id = ctx.unique_name("sim2real-behav-jdst-job-")
    iot.create_job(
        jobId=job_id, targets=[device_arn], document=json.dumps({"action": "calibrate"}),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_job(iot, job_id))

    queued = _until(
        lambda: plane.describe_job_execution(thingName=device, jobId=job_id)["execution"],
        lambda execution: execution["status"] == "QUEUED",
        f"the execution of {job_id} reading QUEUED",
    )
    assert queued["versionNumber"] == 1, f"a new execution is version 1, got {queued!r}"

    for minutes in (0, _MAX_STEP_MINUTES + 1):
        got = _refusal(
            lambda m=minutes: plane.start_next_pending_job_execution(
                thingName=device, stepTimeoutInMinutes=m
            )
        )
        expected = (
            "InvalidRequestException", 400,
            f"Provide valid timeout value, stepTimeoutInMinutes cannot be {minutes}.",
        )
        assert got == expected, f"stepTimeoutInMinutes={minutes}: expected {expected!r}, got {got!r}"

    untouched = plane.describe_job_execution(thingName=device, jobId=job_id)["execution"]
    assert (untouched["status"], untouched["versionNumber"]) == ("QUEUED", 1), (
        f"a refused start must leave the execution QUEUED at version 1, got "
        f"{(untouched['status'], untouched['versionNumber'])!r}"
    )
    assert "startedAt" not in untouched, (
        f"a refused start must not stamp startedAt, got {untouched.get('startedAt')!r}"
    )
    pending = plane.get_pending_job_executions(thingName=device)
    assert [j["jobId"] for j in pending.get("queuedJobs", [])] == [job_id], (
        f"the job must still be queued, got queuedJobs {pending.get('queuedJobs')!r}"
    )
    assert pending.get("inProgressJobs", []) == [], (
        f"nothing may be in progress after refused starts, got {pending.get('inProgressJobs')!r}"
    )

    started = plane.start_next_pending_job_execution(
        thingName=device, stepTimeoutInMinutes=_MAX_STEP_MINUTES
    )["execution"]
    assert (started["jobId"], started["status"]) == (job_id, "IN_PROGRESS"), (
        f"the ceiling value must start {job_id} IN_PROGRESS, got "
        f"{(started.get('jobId'), started.get('status'))!r}"
    )

    running = plane.describe_job_execution(thingName=device, jobId=job_id)["execution"]
    assert running["status"] == "IN_PROGRESS", (
        f"DescribeJobExecution must read IN_PROGRESS after the start, got {running['status']!r}"
    )
    assert running["versionNumber"] == 2, (
        f"one accepted start moves version 1 to 2, got {running['versionNumber']!r}"
    )
    remaining = running.get("approximateSecondsBeforeTimedOut")
    assert isinstance(remaining, int) and 0 < remaining <= _MAX_STEP_MINUTES * 60, (
        f"a {_MAX_STEP_MINUTES}-minute step timer must leave 1..{_MAX_STEP_MINUTES * 60} s, "
        f"got {remaining!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

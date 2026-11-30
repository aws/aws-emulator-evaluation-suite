"""start-next-status-details-malformed-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError, EndpointConnectionError

from behavioral_harness import tags

CHECK = "start-next-status-details-malformed-key-rejected"
GROUP = "start-next-validation"
SERVICES = ["iot-jobs-data"]

_SETTLE_S = 120.0
_KEY_RULES = (
    "Member must have length less than or equal to 128, "
    "Member must have length greater than or equal to 1, "
    "Member must satisfy regular expression pattern: [a-zA-Z0-9:_-]+"
)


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
    """StartNextPendingJobExecution refuses a statusDetails key outside [a-zA-Z0-9:_-]+ with 400
    InvalidRequestException and starts nothing; the same detail under a legal key starts the
    execution and is read back by DescribeJobExecution.
    """
    iot, plane = _device_plane(ctx)

    device = ctx.unique_name("sim2real-behav-jdsd-dev-")
    iot.create_thing(thingName=device)
    ctx.on_cleanup(lambda: iot.delete_thing(thingName=device))
    device_arn = iot.describe_thing(thingName=device)["thingArn"]

    job_id = ctx.unique_name("sim2real-behav-jdsd-job-")
    iot.create_job(
        jobId=job_id, targets=[device_arn], document=json.dumps({"action": "flash"}),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_job(iot, job_id))

    _until(
        lambda: plane.describe_job_execution(thingName=device, jobId=job_id)["execution"],
        lambda execution: execution["status"] == "QUEUED",
        f"the execution of {job_id} reading QUEUED",
    )

    got = _refusal(
        lambda: plane.start_next_pending_job_execution(
            thingName=device, statusDetails={"stage.one": "warm"}
        )
    )
    expected = (
        "InvalidRequestException", 400,
        "1 validation error detected: Value '{stage.one=warm}' at 'statusDetails' failed to "
        f"satisfy constraint: Map keys must satisfy constraint: [{_KEY_RULES}]",
    )
    assert got == expected, f"a dotted statusDetails key: expected {expected!r}, got {got!r}"

    untouched = plane.describe_job_execution(thingName=device, jobId=job_id)["execution"]
    assert (untouched["status"], untouched["versionNumber"]) == ("QUEUED", 1), (
        f"the refused start must leave the execution QUEUED at version 1, got "
        f"{(untouched['status'], untouched['versionNumber'])!r}"
    )
    assert "statusDetails" not in untouched, (
        f"the refused details must not be stored, got {untouched.get('statusDetails')!r}"
    )

    started = plane.start_next_pending_job_execution(
        thingName=device, statusDetails={"stage:one": "warm"}
    )["execution"]
    assert (started["jobId"], started["status"]) == (job_id, "IN_PROGRESS"), (
        f"a legal key must start {job_id} IN_PROGRESS, got "
        f"{(started.get('jobId'), started.get('status'))!r}"
    )

    stored = plane.describe_job_execution(thingName=device, jobId=job_id)["execution"]
    assert stored.get("statusDetails") == {"stage:one": "warm"}, (
        f"DescribeJobExecution must read back the accepted details, got "
        f"{stored.get('statusDetails')!r}"
    )
    assert (stored["status"], stored["versionNumber"]) == ("IN_PROGRESS", 2), (
        f"one accepted start moves the execution to IN_PROGRESS version 2, got "
        f"{(stored['status'], stored['versionNumber'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""failed-execution-terminal-read-rejected-and-not-restarted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError, EndpointConnectionError

from behavioral_harness import tags

CHECK = "failed-execution-terminal-read-rejected-and-not-restarted"
GROUP = "device-reported-failure"
SERVICES = ["iot-jobs-data"]

_TERMINAL_MESSAGE = "Job Execution has reached terminal state. It is neither IN_PROGRESS nor QUEUED"


def _clients(ctx):
    """The IoT control plane and a jobs data-plane client at the account's own ATS endpoint."""
    iot = ctx.client("iot")
    ats = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    return iot, ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(ats))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, HTTP status, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Message"],
        )
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _wait_for(read, done, what, budget_s=180.0):
    """Re-read until ``done(value)``; a new execution and a new ATS host both appear late."""
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        try:
            seen = read()
            if done(seen):
                return seen
        except (ClientError, EndpointConnectionError) as exc:
            seen = exc
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s}s; last read {seen!r}")
        time.sleep(2)


@tags(
    "axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "concern:data-plane",
    "dp:api", "plane:data", "plane:control",
)
def run(ctx) -> None:
    """A device-reported FAILED execution leaves the pending queue for good: the data-plane read is
    TerminalStateException 410, nothing restarts it, a later update is refused 409, and the control
    plane keeps FAILED with the device's failure details.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-jobs-lifecycle.html
    """
    iot, jobs = _clients(ctx)

    device = ctx.unique_name("sim2real-behav-ijd-fail-")
    iot.create_thing(thingName=device)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=device), "ResourceNotFoundException"))
    device_arn = iot.describe_thing(thingName=device)["thingArn"]

    job_id = ctx.unique_name("sim2real-behav-ijd-failjob-")
    iot.create_job(
        jobId=job_id, targets=[device_arn], targetSelection="SNAPSHOT",
        document=json.dumps({"action": "flash-firmware", "firmware": "2.0.1"}),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_job(jobId=job_id, force=True), "ResourceNotFoundException")
    )

    _wait_for(
        lambda: jobs.describe_job_execution(thingName=device, jobId=job_id)["execution"],
        lambda e: e["status"] == "QUEUED",
        f"the execution of {job_id} reaching QUEUED",
    )

    started = jobs.start_next_pending_job_execution(
        thingName=device, statusDetails={"step": "flashing"}
    )["execution"]
    assert started["jobId"] == job_id and started["status"] == "IN_PROGRESS", (
        f"StartNextPendingJobExecution should start {job_id} IN_PROGRESS, got "
        f"{started.get('jobId')!r} in {started.get('status')!r}"
    )

    # Positive control: while the execution is live, the data-plane read answers it.
    live = jobs.describe_job_execution(thingName=device, jobId=job_id)["execution"]
    assert live["status"] == "IN_PROGRESS", f"live read status was {live['status']!r}"

    failed = jobs.update_job_execution(
        thingName=device, jobId=job_id, status="FAILED",
        statusDetails={"reason": "checksum-mismatch"},
        expectedVersion=live["versionNumber"], includeJobExecutionState=True,
    )["executionState"]
    assert failed["status"] == "FAILED", f"the update answered status {failed['status']!r}"
    assert failed["versionNumber"] == live["versionNumber"] + 1, (
        f"reporting FAILED should advance the version from {live['versionNumber']} by one, got "
        f"{failed['versionNumber']!r}"
    )

    latest = _refusal(lambda: jobs.describe_job_execution(thingName=device, jobId=job_id))
    assert latest == ("TerminalStateException", 410, _TERMINAL_MESSAGE), (
        f"reading the FAILED execution answered {latest!r}"
    )
    numbered = _refusal(
        lambda: jobs.describe_job_execution(thingName=device, jobId=job_id, executionNumber=1)
    )
    assert numbered == ("TerminalStateException", 410, _TERMINAL_MESSAGE), (
        f"reading the FAILED execution by its number answered {numbered!r}"
    )

    pending = jobs.get_pending_job_executions(thingName=device)
    listed = [j["jobId"] for j in pending["queuedJobs"] + pending["inProgressJobs"]]
    assert job_id not in listed, f"the FAILED execution is still pending: {listed!r}"

    restart = jobs.start_next_pending_job_execution(thingName=device)
    assert "execution" not in restart, (
        f"with only a FAILED execution, StartNextPendingJobExecution started {restart['execution']!r}"
    )

    reopen = _refusal(
        lambda: jobs.update_job_execution(thingName=device, jobId=job_id, status="IN_PROGRESS")
    )
    assert reopen[:2] == ("InvalidStateTransitionException", 409), (
        f"moving the FAILED execution back to IN_PROGRESS answered {reopen!r}"
    )
    assert reopen[2].endswith("has already finished with status FAILED"), (
        f"moving the FAILED execution back to IN_PROGRESS answered {reopen!r}"
    )

    # The data plane no longer reads a terminal execution, so the control plane is the reader.
    record = iot.describe_job_execution(jobId=job_id, thingName=device)["execution"]
    assert record["status"] == "FAILED", f"the control plane reports {record['status']!r}"
    assert record["statusDetails"]["detailsMap"] == {"reason": "checksum-mismatch"}, (
        f"the control plane kept details {record['statusDetails']!r}"
    )
    assert record["versionNumber"] == failed["versionNumber"], (
        f"the refused update moved the version from {failed['versionNumber']} to "
        f"{record['versionNumber']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

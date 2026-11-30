"""cancel-in-progress-job-execution-without-force-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-in-progress-job-execution-without-force-rejected"
GROUP = "jobs"
SERVICES = ["iot"]


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


def _execution_status(iot, job_id: str, thing: str):
    """The control-plane status of ``thing``'s execution of ``job_id``, or None while absent."""
    try:
        got = iot.describe_job_execution(jobId=job_id, thingName=thing)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise
    return got["execution"]["status"]


def _wait_status(iot, job_id: str, thing: str, want: str, budget_s: float = 120.0) -> None:
    """Poll the execution until it reports ``want``; raise naming the last status otherwise."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        last = _execution_status(iot, job_id, thing)
        if last == want:
            return
        time.sleep(2)
    raise AssertionError(f"execution on {thing!r} never reached {want!r}; last status {last!r}")


def _delete_job(iot, job_id: str, budget_s: float = 150.0) -> None:
    """Force-delete the job and wait until DescribeJob no longer finds it."""
    try:
        iot.delete_job(jobId=job_id, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            iot.describe_job(jobId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"job {job_id!r} still present {budget_s}s after DeleteJob")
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
    """A job execution a device started cannot be canceled without force, while a QUEUED one can;
    the device still sees it IN_PROGRESS until a forced cancel makes it terminal.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_CancelJobExecution.html
    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/jobs-http-device-api.html
    """
    iot = ctx.client("iot")
    jobs_ep = ctx.endpoint_url(iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"])
    device = ctx.client("iot-jobs-data", endpoint_url=jobs_ep)

    started = ctx.unique_name("sim2real-behav-iot-run-")
    waiting = ctx.unique_name("sim2real-behav-iot-wait-")
    arns = {}
    for thing in (started, waiting):
        arns[thing] = iot.create_thing(thingName=thing)["thingArn"]
        ctx.on_cleanup(
            _teardown(lambda t=thing: iot.delete_thing(thingName=t), "ResourceNotFoundException")
        )

    job_id = ctx.unique_name("sim2real-behav-iot-job-")
    iot.create_job(
        jobId=job_id,
        targets=[arns[started], arns[waiting]],
        document=json.dumps({"step": "report-version"}),
        targetSelection="SNAPSHOT",
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_job(iot, job_id))

    for thing in (started, waiting):
        _wait_status(iot, job_id, thing, "QUEUED")

    nxt = device.start_next_pending_job_execution(thingName=started)
    assert nxt.get("execution", {}).get("jobId") == job_id, (
        f"the device's next pending execution was {nxt.get('execution')!r}, expected job {job_id!r}"
    )
    assert nxt["execution"]["status"] == "IN_PROGRESS", (
        f"StartNextPendingJobExecution left the execution {nxt['execution']['status']!r}"
    )

    # Positive control: the QUEUED neighbour is canceled without force.
    iot.cancel_job_execution(jobId=job_id, thingName=waiting)
    _wait_status(iot, job_id, waiting, "CANCELED")

    code, message = _refusal(lambda: iot.cancel_job_execution(jobId=job_id, thingName=started))
    assert (code, message) == (
        "InvalidStateTransitionException",
        f"Job execution for thing {started} within job {job_id} cannot be canceled.",
    ), f"canceling the IN_PROGRESS execution without force gave {code!r}: {message!r}"

    seen = device.describe_job_execution(jobId=job_id, thingName=started)["execution"]
    assert seen["status"] == "IN_PROGRESS", (
        f"after the refused cancel the device reads the execution as {seen['status']!r}"
    )
    assert _execution_status(iot, job_id, started) == "IN_PROGRESS", (
        "after the refused cancel the control plane no longer reports the execution IN_PROGRESS"
    )

    iot.cancel_job_execution(jobId=job_id, thingName=started, force=True)
    _wait_status(iot, job_id, started, "CANCELED")
    # The device plane serves only pending executions; a canceled one is terminal there.
    code, message = _refusal(
        lambda: device.describe_job_execution(jobId=job_id, thingName=started)
    )
    assert (code, message) == (
        "TerminalStateException",
        "Job Execution has reached terminal state. It is neither IN_PROGRESS nor QUEUED",
    ), f"the device's read of the force-canceled execution gave {code!r}: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

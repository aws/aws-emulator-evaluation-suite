"""canceled-execution-device-read-refused-terminal-while-twin-stays-queued."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError, EndpointConnectionError

from behavioral_harness import tags

CHECK = "canceled-execution-device-read-refused-terminal-while-twin-stays-queued"
GROUP = "terminal-state"
SERVICES = ["iot", "iot-jobs-data"]

_WAIT_S = 150.0
_TERMINAL_MESSAGE = "Job Execution has reached terminal state. It is neither IN_PROGRESS nor QUEUED"


def _device_client(ctx, iot):
    """The jobs data-plane client, dialed at the account's ATS data endpoint the control plane names."""
    address = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    return ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(address))


def _refusal(call):
    """(code, HTTP status, message) of the refusal ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"].get("Message"),
        )
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _wait_for(read, done, what):
    """Re-read until ``done`` holds; job executions and cancellations become visible eventually."""
    deadline = time.monotonic() + _WAIT_S
    seen = None
    while True:
        try:
            seen = read()
            if done(seen):
                return seen
        except EndpointConnectionError as exc:
            seen = exc
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {_WAIT_S}s; last read {seen!r}")
        time.sleep(2)


def _remove_job(iot, job_id):
    """Cancel then force-delete the job; only its own not-found means it is already gone."""
    try:
        iot.cancel_job(jobId=job_id, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    try:
        iot.delete_job(jobId=job_id, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _remove_thing(iot, name):
    """Delete the thing; a not-found answer means it is already gone."""
    try:
        iot.delete_thing(thingName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _queued_ids(device, thing):
    return [j["jobId"] for j in device.get_pending_job_executions(thingName=thing)["queuedJobs"]]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once the control plane cancels one thing's queued execution, the device-side read of it is
    refused TerminalStateException 410 and an update is refused 409 naming CANCELED, while the
    same job's execution on a second thing is still read as QUEUED and accepts that update.
    """
    iot = ctx.client("iot")
    device = _device_client(ctx, iot)

    canceled_thing = ctx.unique_name("sim2real-jd-cxl-")
    twin_thing = ctx.unique_name("sim2real-jd-twin-")
    arns = []
    for name in (canceled_thing, twin_thing):
        iot.create_thing(thingName=name)
        ctx.on_cleanup(lambda n=name: _remove_thing(iot, n))
        arns.append(iot.describe_thing(thingName=name)["thingArn"])

    job_id = ctx.unique_name("sim2real-jd-cxljob-")
    iot.create_job(
        jobId=job_id, targets=arns, document=json.dumps({"action": "calibrate"}),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_job(iot, job_id))

    for name in (canceled_thing, twin_thing):
        _wait_for(lambda n=name: _queued_ids(device, n), lambda ids: job_id in ids,
                  f"the execution of {job_id} queued for {name}")

    # Positive control: before the cancel, the device reads its execution as QUEUED.
    before = device.describe_job_execution(thingName=canceled_thing, jobId=job_id)["execution"]
    assert before["status"] == "QUEUED", f"before the cancel the read gave {before['status']!r}"

    iot.cancel_job_execution(jobId=job_id, thingName=canceled_thing)
    ended = _wait_for(
        lambda: iot.describe_job_execution(jobId=job_id, thingName=canceled_thing)["execution"],
        lambda e: e["status"] == "CANCELED",
        f"the control plane reporting {canceled_thing}'s execution CANCELED",
    )
    assert ended["executionNumber"] == before["executionNumber"], (
        f"the canceled execution is number {ended['executionNumber']!r}, "
        f"expected {before['executionNumber']!r}"
    )

    read = _refusal(lambda: device.describe_job_execution(thingName=canceled_thing, jobId=job_id))
    assert read == ("TerminalStateException", 410, _TERMINAL_MESSAGE), (
        f"the device read of the canceled execution answered {read!r}"
    )
    numbered = _refusal(lambda: device.describe_job_execution(
        thingName=canceled_thing, jobId=job_id, executionNumber=before["executionNumber"]))
    assert numbered == ("TerminalStateException", 410, _TERMINAL_MESSAGE), (
        f"the read naming the execution number answered {numbered!r}"
    )

    assert job_id not in _queued_ids(device, canceled_thing), (
        f"{job_id} is still listed as queued for {canceled_thing} after its cancel"
    )

    # The cancel was scoped to one thing: the twin's execution of the same job is untouched.
    twin = device.describe_job_execution(thingName=twin_thing, jobId=job_id)["execution"]
    assert (twin["status"], twin["versionNumber"]) == ("QUEUED", 1), (
        f"the twin's execution is {twin['status']!r} at version {twin['versionNumber']!r}, "
        "expected QUEUED at version 1"
    )

    # Positive control: the same device update on the live twin execution is accepted.
    device.update_job_execution(thingName=twin_thing, jobId=job_id, status="IN_PROGRESS")
    moved = _wait_for(
        lambda: iot.describe_job_execution(jobId=job_id, thingName=twin_thing)["execution"],
        lambda e: e["status"] != "QUEUED",
        f"the control plane reporting {twin_thing}'s execution started",
    )
    assert (moved["status"], moved["versionNumber"]) == ("IN_PROGRESS", 2), (
        f"after its update the twin's execution is {moved['status']!r} at version "
        f"{moved['versionNumber']!r}, expected IN_PROGRESS at version 2"
    )

    update = _refusal(lambda: device.update_job_execution(
        thingName=canceled_thing, jobId=job_id, status="IN_PROGRESS"))
    assert update == (
        "InvalidStateTransitionException", 409,
        f"Job {job_id} for {canceled_thing} has already finished with status CANCELED",
    ), f"updating the canceled execution answered {update!r}"

    # The refused update did not revive the canceled execution.
    after = iot.describe_job_execution(jobId=job_id, thingName=canceled_thing)["execution"]
    assert (after["status"], after["versionNumber"]) == ("CANCELED", ended["versionNumber"]), (
        f"after the refused update the execution is {after['status']!r} at version "
        f"{after['versionNumber']!r}, expected CANCELED at {ended['versionNumber']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

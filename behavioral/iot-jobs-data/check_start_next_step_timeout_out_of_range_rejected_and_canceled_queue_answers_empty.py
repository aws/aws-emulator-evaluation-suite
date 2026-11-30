"""start-next-step-timeout-out-of-range-rejected-and-canceled-queue-answers-empty."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError, EndpointConnectionError

from behavioral_harness import tags

CHECK = "start-next-step-timeout-out-of-range-rejected-and-canceled-queue-answers-empty"
GROUP = "start-next-validation"
SERVICES = ["iot", "iot-jobs-data"]

_WAIT_S = 150.0
# Documented range of stepTimeoutInMinutes: 1 to 10080 (seven days).
_STEP_MAX = 10080


def _jobs_endpoint_client(ctx, iot):
    """A jobs data-plane client at the ATS data address DescribeEndpoint publishes."""
    address = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    return ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(address))


def _refused(call):
    """(code, HTTP status, message) that ``call`` is refused with; it must not succeed."""
    try:
        answer = call()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"].get("Message"),
        )
    raise AssertionError(f"expected a refusal, the call answered {answer!r}")


def _until(read, ok, what):
    """Poll ``read`` until ``ok``: a new job's executions and a cancel land eventually."""
    deadline = time.monotonic() + _WAIT_S
    last = None
    while True:
        try:
            last = read()
            if ok(last):
                return last
        except EndpointConnectionError as exc:
            last = exc
        if time.monotonic() > deadline:
            raise AssertionError(f"waited {_WAIT_S}s for {what}; last saw {last!r}")
        time.sleep(2)


def _drop_job(iot, job_id):
    """Force-cancel and force-delete the job, tolerating only its own not-found."""
    for step in (lambda: iot.cancel_job(jobId=job_id, force=True),
                 lambda: iot.delete_job(jobId=job_id, force=True)):
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise


def _drop_thing(iot, name):
    """Delete the thing, tolerating only its own not-found."""
    try:
        iot.delete_thing(thingName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _pending(jobs, thing):
    return jobs.get_pending_job_executions(thingName=thing)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartNextPendingJobExecution refuses stepTimeoutInMinutes 0 and 10081 without starting the
    queued execution, starts it at 10080, and on a thing whose only execution was canceled answers
    200 with no execution rather than a not-found.
    """
    iot = ctx.client("iot")
    jobs = _jobs_endpoint_client(ctx, iot)

    device = ctx.unique_name("sim2real-jd-step-")
    idle = ctx.unique_name("sim2real-jd-idle-")
    arns = []
    for name in (device, idle):
        iot.create_thing(thingName=name)
        ctx.on_cleanup(lambda n=name: _drop_thing(iot, n))
        arns.append(iot.describe_thing(thingName=name)["thingArn"])

    job_id = ctx.unique_name("sim2real-jd-stepjob-")
    iot.create_job(
        jobId=job_id, targets=arns, document=json.dumps({"action": "rotate-logs"}),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_job(iot, job_id))

    for name in (device, idle):
        _until(lambda n=name: [j["jobId"] for j in _pending(jobs, n)["queuedJobs"]],
               lambda ids: job_id in ids, f"{job_id} queued for {name}")

    for bad in (0, _STEP_MAX + 1):
        got = _refused(lambda b=bad: jobs.start_next_pending_job_execution(
            thingName=device, stepTimeoutInMinutes=b))
        assert got == (
            "InvalidRequestException", 400,
            f"Provide valid timeout value, stepTimeoutInMinutes cannot be {bad}.",
        ), f"stepTimeoutInMinutes={bad} answered {got!r}"

    # The refused starts left the execution queued and unversioned.
    still = jobs.describe_job_execution(thingName=device, jobId=job_id)["execution"]
    assert (still["status"], still["versionNumber"]) == ("QUEUED", 1), (
        f"after the refused starts the execution is {still['status']!r} at version "
        f"{still['versionNumber']!r}, expected QUEUED at 1"
    )

    # Legal neighbour: the documented maximum starts it.
    started = jobs.start_next_pending_job_execution(
        thingName=device, stepTimeoutInMinutes=_STEP_MAX)["execution"]
    assert (started["jobId"], started["status"]) == (job_id, "IN_PROGRESS"), (
        f"a start at {_STEP_MAX} minutes gave {started['jobId']!r} in {started['status']!r}"
    )
    seen = iot.describe_job_execution(jobId=job_id, thingName=device)["execution"]
    assert seen["status"] == "IN_PROGRESS", (
        f"the control plane reads the started execution as {seen['status']!r}"
    )
    queue = _pending(jobs, device)
    assert [j["jobId"] for j in queue["inProgressJobs"]] == [job_id], (
        f"in-progress jobs for the device are {queue['inProgressJobs']!r}, expected only {job_id}"
    )

    # A queue whose only execution was canceled is empty, not missing.
    iot.cancel_job_execution(jobId=job_id, thingName=idle)
    _until(lambda: iot.describe_job_execution(jobId=job_id, thingName=idle)["execution"]["status"],
           lambda s: s == "CANCELED", f"{idle}'s execution canceled")
    nothing = jobs.start_next_pending_job_execution(thingName=idle)
    assert "execution" not in nothing, (
        f"a start on a queue holding only a canceled execution returned {nothing['execution']!r}"
    )
    empty = _pending(jobs, idle)
    assert (empty["queuedJobs"], empty["inProgressJobs"]) == ([], []), (
        f"the canceled thing's pending lists are {empty['queuedJobs']!r} and "
        f"{empty['inProgressJobs']!r}, expected both empty"
    )
    revived = iot.describe_job_execution(jobId=job_id, thingName=idle)["execution"]
    assert revived["status"] == "CANCELED", (
        f"the empty start changed the canceled execution to {revived['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

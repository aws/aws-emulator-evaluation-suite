"""cancel-job-cancels-queued-executions-and-spares-started-ones."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cancel-job-cancels-queued-executions-and-spares-started-ones"
GROUP = "job-lifecycle"
SERVICES = ["iot"]

_REASON = "ROLLOUT_HALTED"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)`` holds; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    pause = 0.5
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _drop_job(iot, job_id: str, budget_s: float) -> None:
    """Force-delete the job and wait until DescribeJob no longer finds it."""
    try:
        iot.delete_job(jobId=job_id, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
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
            raise AssertionError(f"job {job_id} still described {budget_s:.0f}s after DeleteJob")
        time.sleep(2)


def _execution(iot, job_id: str, thing: str) -> dict:
    return iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]


def _status_once_created(iot, job_id: str, thing: str):
    """The execution's status, or None while the job has not rolled it out yet."""
    try:
        return _execution(iot, job_id, thing)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CancelJob cancels only the QUEUED execution: a device's IN_PROGRESS one and a SUCCEEDED one
    stay as they were and the device still sees its started job, until force cancels the started one.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/manage-job-cli.html
    """
    iot = ctx.client("iot")
    address = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    device = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(address))
    wait_s = max(60.0, min(180.0, ctx.time_left() / 6))

    waiting = ctx.unique_name("sim2real-cj-waiting-")
    working = ctx.unique_name("sim2real-cj-working-")
    finished = ctx.unique_name("sim2real-cj-finished-")
    arns = []
    for name in (waiting, working, finished):
        arns.append(iot.create_thing(thingName=name)["thingArn"])
        ctx.on_cleanup(_teardown(lambda n=name: iot.delete_thing(thingName=n),
                                 "ResourceNotFoundException"))

    job_id = ctx.unique_name("sim2real-cj-job-")
    iot.create_job(
        jobId=job_id, targets=arns, document=json.dumps({"step": "calibrate"}),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_job(iot, job_id, 120.0))

    for name in (waiting, working, finished):
        _wait_for(lambda n=name: _status_once_created(iot, job_id, n), lambda s: s == "QUEUED",
                  f"{name}'s execution reaching QUEUED", wait_s)

    for name in (working, finished):
        started = device.start_next_pending_job_execution(thingName=name)["execution"]
        assert (started["jobId"], started["status"]) == (job_id, "IN_PROGRESS"), (
            f"the device start on {name} gave job {started['jobId']!r} in {started['status']!r}"
        )
    device.update_job_execution(thingName=finished, jobId=job_id, status="SUCCEEDED")

    iot.cancel_job(jobId=job_id, reasonCode=_REASON, comment="halting the rollout")
    job = _wait_for(lambda: iot.describe_job(jobId=job_id)["job"], lambda j: j["status"] == "CANCELED",
                    "the job reaching CANCELED", wait_s)
    assert job.get("reasonCode") == _REASON, (
        f"the canceled job carries reasonCode {job.get('reasonCode')!r}, expected {_REASON!r}"
    )
    _wait_for(lambda: _execution(iot, job_id, waiting)["status"], lambda s: s == "CANCELED",
              f"{waiting}'s QUEUED execution reaching CANCELED", wait_s)

    kept = _execution(iot, job_id, working)
    assert kept["status"] == "IN_PROGRESS", (
        f"CancelJob without force moved the started execution to {kept['status']!r}"
    )
    done = _execution(iot, job_id, finished)
    assert done["status"] == "SUCCEEDED", (
        f"CancelJob moved the SUCCEEDED execution to {done['status']!r}"
    )
    queue = device.get_pending_job_executions(thingName=working)
    assert ([j["jobId"] for j in queue["inProgressJobs"]], queue["queuedJobs"]) == ([job_id], []), (
        f"the device's pending lists after the cancel are in-progress {queue['inProgressJobs']!r} "
        f"and queued {queue['queuedJobs']!r}, expected only {job_id} in progress"
    )
    emptied = device.get_pending_job_executions(thingName=waiting)
    assert (emptied["inProgressJobs"], emptied["queuedJobs"]) == ([], []), (
        f"the canceled thing still lists in-progress {emptied['inProgressJobs']!r} "
        f"and queued {emptied['queuedJobs']!r}"
    )

    iot.cancel_job(jobId=job_id, force=True)
    _wait_for(lambda: _execution(iot, job_id, working)["status"], lambda s: s == "CANCELED",
              f"{working}'s IN_PROGRESS execution reaching CANCELED under force", wait_s)
    still = _execution(iot, job_id, finished)
    assert still["status"] == "SUCCEEDED", (
        f"the forced cancel moved the SUCCEEDED execution to {still['status']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

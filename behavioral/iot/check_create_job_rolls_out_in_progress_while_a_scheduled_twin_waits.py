"""create-job-rolls-out-in-progress-while-a-scheduled-twin-waits."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-job-rolls-out-in-progress-while-a-scheduled-twin-waits"
GROUP = "jobs"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _converge(read, ready, *, budget_s: float = 60.0):
    """Re-read until ``ready(value)`` holds; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"no converged read within {budget_s}s; last value {value!r}")
        time.sleep(2.0)


def _job_status(iot, job_id: str) -> str:
    return iot.describe_job(jobId=job_id)["job"]["status"]


def _execution(iot, job_id: str, thing: str):
    """The job's execution on ``thing``, or None while the rollout has not created it."""
    try:
        return iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _pending(jobs_data, thing: str) -> dict:
    """The thing's pending job ids as the device sees them, split into in-progress and queued."""
    got = jobs_data.get_pending_job_executions(thingName=thing)
    return {
        "inProgress": sorted(j["jobId"] for j in got.get("inProgressJobs", [])),
        "queued": sorted(j["jobId"] for j in got.get("queuedJobs", [])),
    }


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A job created without a schedule is IN_PROGRESS and its execution reaches the device's pending
    queue; its twin with a future startTime is SCHEDULED and has no execution on the same thing.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-jobs-lifecycle.html
    """
    iot = ctx.client("iot")
    data_host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    jobs_data = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(data_host))
    tag_list = [{"Key": "sim2real", "Value": CHECK}]
    document = '{"operation": "report-firmware"}'

    thing = ctx.unique_name("sim2real-jobrun-thing-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    rolling = ctx.unique_name("sim2real-jobrun-now-")
    iot.create_job(jobId=rolling, targets=[thing_arn], document=document,
                   targetSelection="SNAPSHOT", tags=tag_list)
    ctx.on_cleanup(_teardown(lambda: iot.delete_job(jobId=rolling, force=True),
                             "ResourceNotFoundException"))

    start = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=2)
    waiting = ctx.unique_name("sim2real-jobrun-later-")
    iot.create_job(jobId=waiting, targets=[thing_arn], document=document,
                   targetSelection="SNAPSHOT", tags=tag_list,
                   schedulingConfig={"startTime": start.strftime("%Y-%m-%dT%H:%M")})
    ctx.on_cleanup(_teardown(lambda: iot.delete_job(jobId=waiting, force=True),
                             "ResourceNotFoundException"))

    status = _converge(lambda: _job_status(iot, rolling), lambda s: s == "IN_PROGRESS")
    assert status == "IN_PROGRESS", f"the unscheduled job reports {status!r}, expected IN_PROGRESS"

    execution = _converge(
        lambda: _execution(iot, rolling, thing),
        lambda e: e is not None and e.get("status") == "QUEUED",
    )
    assert execution["thingArn"] == thing_arn, (
        f"the rolled-out execution names thing {execution.get('thingArn')!r}, not the job's target"
    )

    held = iot.describe_job(jobId=waiting)["job"]
    assert held["status"] == "SCHEDULED", (
        f"the job with a startTime two days out reports {held['status']!r}, expected SCHEDULED"
    )

    pending = _converge(lambda: _pending(jobs_data, thing), lambda p: rolling in p["queued"])
    assert pending == {"inProgress": [], "queued": [rolling]}, (
        f"the device's pending executions are {pending!r}; expected only the unscheduled job queued"
    )

    got = _refusal(lambda: iot.describe_job_execution(jobId=waiting, thingName=thing))
    assert got == ("ResourceNotFoundException", (
        f"Job execution for thing {thing} cannot be found within job {waiting}."
    )), (
        f"reading the scheduled job's execution on the thing answered {got!r}, "
        f"expected ResourceNotFoundException since nothing was rolled out"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

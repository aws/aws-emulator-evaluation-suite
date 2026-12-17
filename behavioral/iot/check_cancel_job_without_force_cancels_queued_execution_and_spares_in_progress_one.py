"""cancel-job-without-force-cancels-queued-execution-and-spares-in-progress-one."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'cancel-job-without-force-cancels-queued-execution-and-spares-in-progress-one'
GROUP = 'job-cancellation'
SERVICES = ['iot']

_REASON = "OPERATOR_STOP"
_COMMENT = "halted before rollout"


def _swallow_missing(undo, *gone: str):
    """Run ``undo``; only the listed not-found codes count as already gone, anything else raises."""
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone:
            raise


def _until(read, ok, what: str, budget_s: float = 90.0):
    """Poll ``read()`` until ``ok`` holds for its value; raise naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _execution_status(iot, job_id: str, thing: str):
    """The control-plane status of one thing's execution, or None while it is not yet visible."""
    try:
        return iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _job_gone(iot, job_id: str) -> bool:
    try:
        iot.describe_job(jobId=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _remove_job(iot, job_id: str) -> None:
    """Force-delete the job in whatever state it is and wait until it no longer describes."""
    _swallow_missing(lambda: iot.delete_job(jobId=job_id, force=True), "ResourceNotFoundException")
    _until(lambda: _job_gone(iot, job_id), bool, f"deletion of job {job_id}", budget_s=40.0)


def _pending_ids(jobs_data, thing: str):
    page = jobs_data.get_pending_job_executions(thingName=thing)
    queued = {j["jobId"] for j in page["queuedJobs"]}
    running = {j["jobId"] for j in page["inProgressJobs"]}
    return queued, running


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """CancelJob without force moves the job to CANCELED and cancels its QUEUED execution, while an
    execution a device already set IN_PROGRESS stays IN_PROGRESS and the device can still finish it.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_CancelJob.html
    """
    iot = ctx.client("iot")
    jobs_host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    jobs_data = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(jobs_host))

    waiting = ctx.unique_name("sim2real-cjq-")
    working = ctx.unique_name("sim2real-cjw-")
    arns = {}
    for thing in (waiting, working):
        arns[thing] = iot.create_thing(thingName=thing)["thingArn"]
        ctx.on_cleanup(lambda t=thing: _swallow_missing(
            lambda: iot.delete_thing(thingName=t), "ResourceNotFoundException"))

    job_id = ctx.unique_name("sim2real-cj-")
    iot.create_job(
        jobId=job_id,
        targets=[arns[waiting], arns[working]],
        document=json.dumps({"operation": "rotate-log", "level": 2}),
        targetSelection="SNAPSHOT",
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda j=job_id: _remove_job(iot, j))

    for thing in (waiting, working):
        _until(lambda t=thing: _execution_status(iot, job_id, t), lambda s: s == "QUEUED",
               f"QUEUED execution for {thing}")

    moved = jobs_data.update_job_execution(jobId=job_id, thingName=working, status="IN_PROGRESS",
                                          includeJobExecutionState=True)
    assert moved["executionState"]["status"] == "IN_PROGRESS", (
        f"the device's IN_PROGRESS update answered {moved['executionState']!r}"
    )
    _until(lambda: _execution_status(iot, job_id, working), lambda s: s == "IN_PROGRESS",
           "IN_PROGRESS on the control plane for the working thing")

    answer = iot.cancel_job(jobId=job_id, reasonCode=_REASON, comment=_COMMENT)
    assert answer["jobId"] == job_id, f"CancelJob answered jobId {answer.get('jobId')!r}"

    job = _until(lambda: iot.describe_job(jobId=job_id)["job"], lambda j: j["status"] == "CANCELED",
                 "job status CANCELED")
    assert (job.get("reasonCode"), job.get("comment")) == (_REASON, _COMMENT), (
        f"the canceled job kept reasonCode/comment {(job.get('reasonCode'), job.get('comment'))!r}, "
        f"expected {(_REASON, _COMMENT)!r}"
    )

    _until(lambda: _execution_status(iot, job_id, waiting), lambda s: s == "CANCELED",
           "CANCELED execution for the queued thing")
    spared = [_execution_status(iot, job_id, working) for _ in range(3)]
    assert spared == ["IN_PROGRESS"] * 3, (
        f"a cancel without force must leave the IN_PROGRESS execution alone; three reads gave {spared!r}"
    )

    queued, running = _pending_ids(jobs_data, waiting)
    assert job_id not in queued | running, (
        f"the queued thing still sees the canceled job as pending: queued={sorted(queued)!r} "
        f"inProgress={sorted(running)!r}"
    )
    queued, running = _pending_ids(jobs_data, working)
    assert job_id in running and job_id not in queued, (
        f"the working thing should still see the job in progress: queued={sorted(queued)!r} "
        f"inProgress={sorted(running)!r}"
    )

    done = jobs_data.update_job_execution(jobId=job_id, thingName=working, status="SUCCEEDED",
                                         includeJobExecutionState=True)
    assert done["executionState"]["status"] == "SUCCEEDED", (
        f"the device's SUCCEEDED update answered {done['executionState']!r}"
    )
    final = _until(lambda: _execution_status(iot, job_id, working), lambda s: s == "SUCCEEDED",
                   "SUCCEEDED for the working thing")
    assert final == "SUCCEEDED", f"working execution ended {final!r}"

    # Job deletion can outlast the cleanup budget, so the body removes the job and waits here.
    iot.delete_job(jobId=job_id, force=True)
    _until(lambda: _job_gone(iot, job_id), bool, f"deletion of job {job_id}", budget_s=240.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

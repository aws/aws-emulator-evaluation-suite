"""job-abort-on-failed-execution-cancels-queued-twin."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "job-abort-on-failed-execution-cancels-queued-twin"
GROUP = "jobs"
SERVICES = ["iot"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, what: str, budget_s: float = 240.0):
    """Read until ``done`` accepts the value; raise naming the last value once the budget is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"waited {budget_s:.0f}s for {what}; last read {value!r}")
        time.sleep(2)


def _remove_job(ctx, iot, job_id: str) -> None:
    """Force-delete the job, then poll DescribeJob until not-found within the cleanup budget."""
    try:
        iot.delete_job(jobId=job_id, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    stop = time.monotonic() + min(45.0, (ctx.time_left() or 50.0) - 5.0)
    while time.monotonic() < stop:
        try:
            iot.describe_job(jobId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"job {job_id} still described after its forced delete")


def _status(iot, job_id: str, thing: str) -> str:
    return iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]["status"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A device-reported FAILED execution stays FAILED with its details, and meeting the job's
    FAILED abort criterion cancels the job and the execution still queued on the other thing.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/job-configurations-api.html
    """
    iot = ctx.client("iot")
    data_host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    device = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(data_host))

    broken = ctx.unique_name("sim2real-behav-ja-a-")
    waiting = ctx.unique_name("sim2real-behav-ja-b-")
    thing_arns = []
    for name in (broken, waiting):
        # A thing takes no tags, so the marker rides as a registry attribute.
        thing_arns.append(iot.create_thing(
            thingName=name, attributePayload={"attributes": {"sim2real": CHECK}})["thingArn"])
        ctx.on_cleanup(_teardown(lambda n=name: iot.delete_thing(thingName=n),
                                 "ResourceNotFoundException"))
        assert thing_arns[-1] == f"arn:aws:iot:{ctx.region}:{ctx.account}:thing/{name}", (
            "CreateThing returned a thingArn that is not this account and Region's ARN for the new thing"
        )

    job_id = ctx.unique_name("sim2real-behav-ja-")
    iot.create_job(
        jobId=job_id,
        targets=thing_arns,
        document=json.dumps({"firmware": "2.4.1", "action": "flash"}),
        targetSelection="SNAPSHOT",
        abortConfig={"criteriaList": [{
            "failureType": "FAILED", "action": "CANCEL",
            "thresholdPercentage": 50.0, "minNumberOfExecutedThings": 1,
        }]},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _remove_job(ctx, iot, job_id))

    for name in (broken, waiting):
        _poll(lambda n=name: _status(iot, job_id, n) if _has_execution(iot, job_id, n) else None,
              lambda s: s == "QUEUED", f"the execution on {name} to be queued")

    device.update_job_execution(jobId=job_id, thingName=broken, status="IN_PROGRESS")
    device.update_job_execution(jobId=job_id, thingName=broken, status="FAILED",
                                statusDetails={"stage": "verify", "crc": "mismatch"})

    job = _poll(lambda: iot.describe_job(jobId=job_id)["job"],
                lambda j: j["status"] == "CANCELED", "the abort criterion to cancel the job")
    assert job.get("forceCanceled") is not True, (
        f"the aborted job reports forceCanceled={job.get('forceCanceled')!r}; an abort is not a forced cancel"
    )

    failed = iot.describe_job_execution(jobId=job_id, thingName=broken)["execution"]
    assert failed["status"] == "FAILED", (
        f"DescribeJobExecution reported {failed['status']!r} for the failing thing, expected FAILED"
    )
    assert failed.get("statusDetails", {}).get("detailsMap") == {"stage": "verify", "crc": "mismatch"}, (
        f"the failure's status details read back as {failed.get('statusDetails')!r}"
    )

    canceled = _poll(lambda: _status(iot, job_id, waiting), lambda s: s != "QUEUED",
                     "the queued execution to leave QUEUED")
    assert canceled == "CANCELED", (
        f"the never-started execution ended {canceled!r} after the abort, expected CANCELED"
    )
    pending = device.get_pending_job_executions(thingName=waiting)
    held = [e["jobId"] for e in pending.get("queuedJobs", []) + pending.get("inProgressJobs", [])]
    assert job_id not in held, f"the aborted job is still pending on the other thing: {held!r}"

    counts = _poll(
        lambda: iot.describe_job(jobId=job_id)["job"]["jobProcessDetails"],
        lambda d: d.get("numberOfCanceledThings") == 1,
        "the canceled execution to be counted",
    )
    tally = (counts.get("numberOfFailedThings"), counts.get("numberOfCanceledThings"),
             counts.get("numberOfQueuedThings"))
    assert tally == (1, 1, 0), (
        f"aborted job counts (failed, canceled, queued) were {tally!r}, expected (1, 1, 0)"
    )


def _has_execution(iot, job_id: str, thing: str) -> bool:
    try:
        iot.describe_job_execution(jobId=job_id, thingName=thing)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

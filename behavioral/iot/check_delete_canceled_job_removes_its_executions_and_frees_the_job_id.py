"""delete-canceled-job-removes-its-executions-and-frees-the-job-id."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-canceled-job-removes-its-executions-and-frees-the-job-id"
GROUP = "job-lifecycle"
SERVICES = ["iot"]

_DOC = json.dumps({"step": "report-firmware-version"})


def _wait_for(read, done, what, budget_s=180.0):
    """Re-read until ``done(value)`` holds; raise naming the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _execution_or_refusal(iot, job_id, thing):
    try:
        return iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]["status"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")


def _job_status_or_refusal(iot, job_id):
    try:
        return iot.describe_job(jobId=job_id)["job"]["status"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")


def _remove_job(iot, job_id):
    """Cancel a live job, force-delete it, then wait until DescribeJob no longer finds it."""
    status = _job_status_or_refusal(iot, job_id)
    if status in ("IN_PROGRESS", "SCHEDULED"):
        iot.cancel_job(jobId=job_id, force=True)
    if not isinstance(status, tuple) and status != "DELETION_IN_PROGRESS":
        try:
            iot.delete_job(jobId=job_id, force=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    _wait_for(
        lambda: _job_status_or_refusal(iot, job_id),
        lambda v: isinstance(v, tuple) and v[0] == "ResourceNotFoundException",
        f"job {job_id} removal",
    )


def _remove_thing(iot, name):
    try:
        iot.delete_thing(thingName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _executions_for_thing(iot, thing):
    job_ids, token = [], None
    while True:
        kwargs = {"thingName": thing}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_job_executions_for_thing(**kwargs)
        job_ids.extend(e["jobId"] for e in page["executionSummaries"])
        token = page.get("nextToken")
        if not token:
            return job_ids


def _thing_targets_of_job(iot, job_id):
    things, token = [], None
    while True:
        kwargs = {"jobId": job_id}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_job_executions_for_job(**kwargs)
        things.extend(e["thingArn"] for e in page["executionSummaries"])
        token = page.get("nextToken")
        if not token:
            return things


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a canceled job without force removes the execution of every target, then the job,
    and the freed job id then names a new job that carries only the new job's own executions.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_DeleteJob.html
    """
    iot = ctx.client("iot")
    first = ctx.unique_name("sim2real-jdel-a-")
    second = ctx.unique_name("sim2real-jdel-b-")
    arns = {}
    for name in (first, second):
        arns[name] = iot.create_thing(thingName=name)["thingArn"]
        ctx.on_cleanup(lambda n=name: _remove_thing(iot, n))

    job_id = ctx.unique_name("sim2real-jdel-job-")
    iot.create_job(
        jobId=job_id, targets=[arns[first], arns[second]], document=_DOC,
        targetSelection="SNAPSHOT", tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda j=job_id: _remove_job(iot, j))

    for name in (first, second):
        _wait_for(
            lambda n=name: _execution_or_refusal(iot, job_id, n),
            lambda v: v == "QUEUED",
            f"a QUEUED execution of {job_id} for {name}",
        )

    iot.cancel_job(jobId=job_id)
    _wait_for(lambda: _job_status_or_refusal(iot, job_id), lambda v: v == "CANCELED",
              f"job {job_id} reaching CANCELED")

    iot.delete_job(jobId=job_id)
    gone = _wait_for(
        lambda: _job_status_or_refusal(iot, job_id),
        lambda v: isinstance(v, tuple),
        f"job {job_id} disappearing after DeleteJob",
    )
    assert gone == ("ResourceNotFoundException", f"Job {job_id} cannot be found."), (
        f"DescribeJob on the deleted job answered {gone!r}"
    )

    for name in (first, second):
        refused = _execution_or_refusal(iot, job_id, name)
        expected = ("ResourceNotFoundException",
                    f"Job execution cannot be found as the Job {job_id} does not exist.")
        assert refused == expected, (
            f"DescribeJobExecution for {name} after the job was deleted answered {refused!r}, "
            f"expected {expected!r}"
        )
        listed = _executions_for_thing(iot, name)
        assert job_id not in listed, (
            f"ListJobExecutionsForThing for {name} still lists the deleted job: {listed!r}"
        )

    # The freed id now names a new job aimed at one thing only.
    iot.create_job(
        jobId=job_id, targets=[arns[second]], document=_DOC,
        targetSelection="SNAPSHOT", tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    reused = iot.describe_job(jobId=job_id)["job"]
    assert reused["targets"] == [arns[second]], (
        f"the job created under the reused id targets {reused['targets']!r}, expected only the "
        "second thing"
    )
    targets = _wait_for(lambda: _thing_targets_of_job(iot, job_id), lambda v: len(v) >= 1,
                        f"an execution of the reused job {job_id}")
    assert targets == [arns[second]], (
        f"the reused job lists executions for {len(targets)} thing(s), expected only the second "
        f"thing: {targets!r}"
    )
    remaining = _executions_for_thing(iot, first)
    assert job_id not in remaining, (
        f"the first thing, which the reused job never targeted, lists it: {remaining!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

"""snapshot-job-completes-once-its-only-thing-succeeds."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapshot-job-completes-once-its-only-thing-succeeds"
GROUP = "jobs"
SERVICES = ["iot"]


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


def _job_reaches(iot, job_id: str, wanted: str, budget_s: float = 120.0) -> dict:
    """The job record once its status is ``wanted``; raises naming the last status otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        job = iot.describe_job(jobId=job_id)["job"]
        if job["status"] == wanted:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(
                f"job status stayed {job['status']!r} for {budget_s}s, expected {wanted!r}; "
                f"process details {job.get('jobProcessDetails')!r}"
            )
        time.sleep(2)


def _queued_for(iot, thing: str, job_id: str, budget_s: float = 120.0) -> str:
    """Status of the thing's execution of ``job_id`` once the job has rolled it out to the thing."""
    deadline = time.monotonic() + budget_s
    while True:
        pages = iot.get_paginator("list_job_executions_for_thing").paginate(thingName=thing)
        for page in pages:
            for summary in page["executionSummaries"]:
                if summary["jobId"] == job_id:
                    return summary["jobExecutionSummary"]["status"]
        if time.monotonic() > deadline:
            raise AssertionError(f"the job rolled out no execution to its thing in {budget_s}s")
        time.sleep(2)


@tags(
    "axis:happy-path", "cap:c4", "concern:data-plane", "concern:representation",
    "dp:api", "plane:control", "plane:data",
)
def run(ctx) -> None:
    """A SNAPSHOT job aimed at one thing records that selection, queues one execution for the
    thing, and is COMPLETED once the device reports that execution SUCCEEDED.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/key-concepts-jobs.html
    """
    iot = ctx.client("iot")
    jobs_host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    jobs = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(jobs_host))

    thing = ctx.unique_name("sim2real-snapjob-thing-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))
    assert re.fullmatch(rf"arn:aws:iot:[a-z0-9-]+:\d{{12}}:thing/{re.escape(thing)}", thing_arn), (
        "thingArn does not have the arn:aws:iot:<region>:<account>:thing/<thingName> shape"
    )

    job_id = ctx.unique_name("sim2real-snapjob-")
    document = {"operation": "report-firmware", "step": 1}
    iot.create_job(
        jobId=job_id,
        targets=[thing_arn],
        document=json.dumps(document),
        targetSelection="SNAPSHOT",
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_job(jobId=job_id, force=True), "ResourceNotFoundException")
    )

    job = iot.describe_job(jobId=job_id)["job"]
    assert job["targetSelection"] == "SNAPSHOT", (
        f"DescribeJob targetSelection was {job.get('targetSelection')!r}, expected 'SNAPSHOT'"
    )
    assert job["targets"] == [thing_arn], (
        f"DescribeJob targets were {len(job.get('targets', []))} entries, expected only the thing"
    )

    queued = _queued_for(iot, thing, job_id)
    assert queued == "QUEUED", f"the thing's execution of the job reads {queued!r}, not 'QUEUED'"

    started = jobs.start_next_pending_job_execution(thingName=thing).get("execution")
    assert started is not None, "the thing had no pending execution of the SNAPSHOT job"
    assert started["jobId"] == job_id, "the thing's next pending execution belongs to another job"
    assert started["status"] == "IN_PROGRESS", (
        f"the started execution reads {started['status']!r}, expected 'IN_PROGRESS'"
    )
    assert started["jobDocument"] and json.loads(started["jobDocument"]) == document, (
        f"the device received document {started.get('jobDocument')!r}, expected {document!r}"
    )

    jobs.update_job_execution(jobId=job_id, thingName=thing, status="SUCCEEDED")

    done = _job_reaches(iot, job_id, "COMPLETED")
    details = done["jobProcessDetails"]
    assert details["numberOfSucceededThings"] == 1, (
        f"a completed job counts {details.get('numberOfSucceededThings')!r} succeeded things, "
        "expected 1"
    )
    for field in ("numberOfQueuedThings", "numberOfInProgressThings", "numberOfFailedThings"):
        assert details.get(field, 0) == 0, f"a completed job reports {field}={details[field]!r}"

    execution = iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]
    assert execution["status"] == "SUCCEEDED", (
        f"the thing's execution reads {execution['status']!r}, expected 'SUCCEEDED'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

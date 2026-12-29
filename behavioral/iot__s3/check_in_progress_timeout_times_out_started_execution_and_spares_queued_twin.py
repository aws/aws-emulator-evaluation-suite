"""in-progress-timeout-times-out-started-execution-and-spares-queued-twin."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "in-progress-timeout-times-out-started-execution-and-spares-queued-twin"
GROUP = "jobs"
SERVICES = ["iot", "s3"]

_TAG = {"Key": "sim2real", "Value": CHECK}
# A forced job delete finishes in the background, in about two minutes.
_JOB_DELETE_WAIT_S = 600.0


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


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 45.0)))


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _job_gone(ctx, iot, job_id: str) -> None:
    """Wait, backing off, until the job no longer reads; raise if it outlasts the wait."""
    end = _deadline(ctx, _JOB_DELETE_WAIT_S)
    pause = 2.0
    while True:
        try:
            iot.describe_job(jobId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"job {job_id} still reads after its forced delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _drop_job(ctx, iot, job_id: str) -> None:
    """Force-delete the job and wait until it is gone, so its role and bucket outlive it."""
    try:
        iot.delete_job(jobId=job_id, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _job_gone(ctx, iot, job_id)


def _queued(ctx, jobs, thing: str, job_id: str) -> None:
    end = _deadline(ctx, 90.0)
    while True:
        queued = jobs.get_pending_job_executions(thingName=thing).get("queuedJobs", [])
        if any(j.get("jobId") == job_id for j in queued):
            return
        if time.monotonic() > end:
            raise AssertionError(f"no queued execution of the job reached {thing}: {queued!r}")
        time.sleep(2.0)


def _execution(ctx, iot, job_id: str, thing: str, leave: str) -> dict:
    """Read the thing's execution, backing off, until its status is no longer ``leave``."""
    end = _deadline(ctx, 300.0)
    pause = 2.0
    while True:
        execution = iot.describe_job_execution(jobId=job_id, thingName=thing)["execution"]
        if execution["status"] != leave:
            return execution
        if time.monotonic() > end:
            raise AssertionError(f"the execution on {thing} stayed {leave}: {execution!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


# timing:real-time — workflow: 60 s https://docs.aws.amazon.com/iot/latest/developerguide/jobs-configurations-details.html
@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """The in-progress timer of an S3-sourced job starts at IN_PROGRESS: the started execution
    reaches TIMED_OUT while a twin queued as long stays QUEUED and can still succeed.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/jobs-configurations-details.html
    """
    iot = ctx.client("iot")
    s3 = ctx.client("s3")
    jobs = ctx.client(
        "iot-jobs-data",
        endpoint_url=ctx.endpoint_url(
            iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
        ),
    )

    bucket = ctx.unique_name("sim2real-xsvc-iottmo-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    doc_key = "jobs/reboot.json"
    s3.put_object(
        Bucket=bucket, Key=doc_key,
        Body=json.dumps({"operation": "reboot", "batch": bucket}).encode(),
    )

    names = {}
    for label in ("started", "waiting"):
        name = ctx.unique_name(f"sim2real-xsvc-{label}-")
        names[label] = (name, iot.create_thing(thingName=name)["thingArn"])
        ctx.on_cleanup(_teardown(lambda n=name: iot.delete_thing(thingName=n),
                                 "ResourceNotFoundException"))
    (started, started_arn), (waiting, waiting_arn) = names["started"], names["waiting"]

    timeout_minutes = 1
    job_id = ctx.unique_name("sim2real-xsvc-iotjob-")
    ctx.on_cleanup(lambda: _drop_job(ctx, iot, job_id))
    iot.create_job(
        jobId=job_id,
        targets=[started_arn, waiting_arn],
        targetSelection="SNAPSHOT",
        documentSource=f"https://{bucket}.s3.{ctx.region}.amazonaws.com/{doc_key}",
        timeoutConfig={"inProgressTimeoutInMinutes": timeout_minutes},
        tags=[_TAG],
    )
    _queued(ctx, jobs, started, job_id)
    _queued(ctx, jobs, waiting, job_id)

    begun = jobs.start_next_pending_job_execution(thingName=started)["execution"]
    assert (begun["jobId"], begun["status"]) == (job_id, "IN_PROGRESS"), (
        f"the started device's execution reads {begun!r}"
    )
    assert json.loads(begun["jobDocument"]) == {"operation": "reboot", "batch": bucket}, (
        f"the device's document differs from the S3 object: {begun['jobDocument']!r}"
    )

    timed_out = _execution(ctx, iot, job_id, started, "IN_PROGRESS")
    assert timed_out["status"] == "TIMED_OUT", (
        f"the started execution left IN_PROGRESS as {timed_out['status']!r}"
    )
    held = (timed_out["lastUpdatedAt"] - timed_out["startedAt"]).total_seconds()
    assert held >= timeout_minutes * 60, (
        f"the execution timed out {held}s after it started, before its {timeout_minutes} min timer"
    )

    twin = iot.describe_job_execution(jobId=job_id, thingName=waiting)["execution"]
    assert twin["status"] == "QUEUED", f"the never-started twin reads {twin['status']!r}"
    queued_for = (timed_out["lastUpdatedAt"] - twin["queuedAt"]).total_seconds()
    assert queued_for >= timeout_minutes * 60, (
        f"the twin was queued only {queued_for}s when its sibling timed out"
    )

    resumed = jobs.start_next_pending_job_execution(thingName=waiting)["execution"]
    assert resumed["jobId"] == job_id, f"the twin started job {resumed['jobId']!r}"
    jobs.update_job_execution(jobId=job_id, thingName=waiting, status="SUCCEEDED")

    end = _deadline(ctx, 240.0)
    while True:
        job = iot.describe_job(jobId=job_id)["job"]
        if job["status"] == "COMPLETED":
            break
        if time.monotonic() > end:
            raise AssertionError(f"job never reached COMPLETED: {job['status']!r}")
        time.sleep(2.0)
    counts = job["jobProcessDetails"]
    assert (counts.get("numberOfTimedOutThings"), counts.get("numberOfSucceededThings")) == (1, 1), (
        f"the completed job counts {counts!r}, expected one timed-out and one succeeded thing"
    )
    assert job["timeoutConfig"] == {"inProgressTimeoutInMinutes": timeout_minutes}, (
        f"the job reads back timeoutConfig {job['timeoutConfig']!r}"
    )

    _drop_job(ctx, iot, job_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

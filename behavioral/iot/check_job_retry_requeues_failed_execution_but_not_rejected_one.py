"""job-retry-requeues-failed-execution-but-not-rejected-one."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "job-retry-requeues-failed-execution-but-not-rejected-one"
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


def _wait_until(read, done, what: str, budget_s: float = 180.0):
    """Re-read until ``done(value)`` holds; raise quoting the last value when the budget ends."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {last!r}")
        time.sleep(2)


def _delete_job(ctx, iot, job_id: str) -> None:
    """Force-delete the job and wait, inside the cleanup budget, until DescribeJob no longer finds it."""
    try:
        iot.delete_job(jobId=job_id, force=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    budget = min(45.0, (ctx.time_left() or 50.0) - 5.0)
    deadline = time.monotonic() + budget
    while time.monotonic() < deadline:
        try:
            iot.describe_job(jobId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"job {job_id} was still present {budget:.0f}s after its forced delete")


def _attempts(iot, thing: str, job_id: str) -> list:
    """Every execution summary the thing holds for this job, oldest attempt first."""
    out = []
    token = None
    while True:
        kw = {"thingName": thing, "jobId": job_id, "maxResults": 50}
        if token:
            kw["nextToken"] = token
        page = iot.list_job_executions_for_thing(**kw)
        out.extend(s["jobExecutionSummary"] for s in page.get("executionSummaries", []))
        token = page.get("nextToken")
        if not token:
            break
    return sorted(out, key=lambda s: (s.get("retryAttempt", 0), s.get("executionNumber", 0)))


@tags("axis:negative-delivery", "cap:c1", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A job retrying every failure type re-queues a device-reported FAILED execution, yet a
    REJECTED one stays REJECTED with no new attempt, and the job completes once the retry succeeds.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/jobs-configurations-details.html
    """
    iot = ctx.client("iot")
    endpoint = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    jobs = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(endpoint))

    refusing = ctx.unique_name("sim2real-behav-jr-rej-")
    failing = ctx.unique_name("sim2real-behav-jr-fail-")
    arns = {}
    for thing in (refusing, failing):
        # A thing takes no tags, so the marker rides as a registry attribute.
        arns[thing] = iot.create_thing(
            thingName=thing, attributePayload={"attributes": {"sim2real": CHECK}})["thingArn"]
        ctx.on_cleanup(_teardown(lambda t=thing: iot.delete_thing(thingName=t),
                                 "ResourceNotFoundException"))
        assert arns[thing] == f"arn:aws:iot:{ctx.region}:{ctx.account}:thing/{thing}", (
            "CreateThing returned a thingArn that is not this account and Region's ARN for the new thing"
        )

    job_id = ctx.unique_name("sim2real-behav-jr-")
    iot.create_job(
        jobId=job_id,
        targets=[arns[refusing], arns[failing]],
        document=json.dumps({"operation": "calibrate", "sensor": "thermo-2"}),
        targetSelection="SNAPSHOT",
        jobExecutionsRetryConfig={"criteriaList": [{"failureType": "ALL", "numberOfRetries": 1}]},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_job(ctx, iot, job_id))

    for thing in (refusing, failing):
        _wait_until(
            lambda t=thing: [s["status"] for s in _attempts(iot, t, job_id)],
            lambda st: st == ["QUEUED"],
            f"the first attempt of the job reaching {thing}",
        )

    jobs.update_job_execution(jobId=job_id, thingName=refusing, status="REJECTED",
                              statusDetails={"cause": "unsupported-hardware"})
    jobs.update_job_execution(jobId=job_id, thingName=failing, status="IN_PROGRESS")
    jobs.update_job_execution(jobId=job_id, thingName=failing, status="FAILED",
                              statusDetails={"cause": "download-interrupted"})

    # The control: the FAILED attempt is followed by a second, queued attempt.
    retried = _wait_until(
        lambda: _attempts(iot, failing, job_id),
        lambda s: len(s) == 2 and s[-1]["status"] == "QUEUED",
        "a retry attempt for the FAILED execution",
    )
    assert [a["status"] for a in retried] == ["FAILED", "QUEUED"], (
        f"FAILED execution's attempts were {retried!r}, expected FAILED then a QUEUED retry"
    )
    assert retried[-1].get("retryAttempt") == 1, (
        f"the queued attempt carries retryAttempt={retried[-1].get('retryAttempt')!r}, expected 1"
    )

    # The rejected execution, read once the retry of its twin is visible, holds a single attempt.
    rejected_attempts = _attempts(iot, refusing, job_id)
    assert [a["status"] for a in rejected_attempts] == ["REJECTED"], (
        f"REJECTED execution's attempts were {rejected_attempts!r}; a rejection is never retried"
    )
    described = iot.describe_job_execution(jobId=job_id, thingName=refusing)["execution"]
    assert described["status"] == "REJECTED", (
        f"DescribeJobExecution reported {described['status']!r} for the rejected thing, expected REJECTED"
    )
    assert described.get("statusDetails", {}).get("detailsMap") == {"cause": "unsupported-hardware"}, (
        f"the rejection's status details read back as {described.get('statusDetails')!r}"
    )
    pending = jobs.get_pending_job_executions(thingName=refusing)
    pending_ids = [e["jobId"] for e in pending.get("queuedJobs", []) + pending.get("inProgressJobs", [])]
    assert job_id not in pending_ids, (
        f"the rejected thing still has the job pending: {pending_ids!r}"
    )

    nxt = jobs.start_next_pending_job_execution(thingName=failing).get("execution", {})
    assert nxt.get("jobId") == job_id, f"the retried thing was handed {nxt!r}, expected the job's retry"
    jobs.update_job_execution(jobId=job_id, thingName=failing, status="SUCCEEDED")

    job = _wait_until(
        lambda: iot.describe_job(jobId=job_id)["job"],
        lambda j: j["status"] == "COMPLETED",
        "the job completing after every execution became terminal",
    )
    details = job["jobProcessDetails"]
    counts = (details.get("numberOfRejectedThings"), details.get("numberOfSucceededThings"),
              details.get("numberOfFailedThings"))
    # The failed first attempt stays counted beside the retry that succeeded.
    assert counts == (1, 1, 1), (
        f"completed job counts (rejected, succeeded, failed) were {counts!r}, expected (1, 1, 1)"
    )
    final = iot.describe_job_execution(jobId=job_id, thingName=refusing)["execution"]
    assert final["status"] == "REJECTED", (
        f"the rejected execution read {final['status']!r} after the job completed"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

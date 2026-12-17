"""create-job-configuration-reads-back-through-describe-job."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-job-configuration-reads-back-through-describe-job"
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


def _poll(read, *, budget_s: float = 60.0):
    """First truthy ``read()`` result within ``budget_s``; raises when none arrives."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached within {budget_s}s")
        time.sleep(1.0)


def _executions_for(iot, job_id: str) -> list:
    pages = iot.get_paginator("list_job_executions_for_job").paginate(jobId=job_id)
    return [e for page in pages for e in page["executionSummaries"]]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every configuration member CreateJob was given reads back unchanged from DescribeJob,
    the stored document from GetJobDocument, and the one target thing gets a queued execution.
    """
    iot = ctx.client("iot")
    thing = ctx.unique_name("sim2real-jobcfg-thing-")
    job_id = ctx.unique_name("sim2real-jobcfg-")

    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    document = json.dumps({"operation": "report-version", "step": 3}, sort_keys=True)
    description = "rollout of the version report step"
    rollout = {"maximumPerMinute": 7}
    abort = {
        "criteriaList": [
            {
                "failureType": "FAILED",
                "action": "CANCEL",
                "thresholdPercentage": 40.0,
                "minNumberOfExecutedThings": 3,
            }
        ]
    }
    timeout = {"inProgressTimeoutInMinutes": 25}
    retry = {"criteriaList": [{"failureType": "TIMED_OUT", "numberOfRetries": 2}]}

    created = iot.create_job(
        jobId=job_id,
        targets=[thing_arn],
        document=document,
        description=description,
        targetSelection="SNAPSHOT",
        jobExecutionsRolloutConfig=rollout,
        abortConfig=abort,
        timeoutConfig=timeout,
        jobExecutionsRetryConfig=retry,
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda: iot.delete_job(jobId=job_id, force=True), "ResourceNotFoundException")
    )
    assert created["jobId"] == job_id, f"CreateJob answered jobId {created['jobId']!r}, sent {job_id!r}"
    expected_arn = f"arn:aws:iot:{ctx.region}:{ctx.account}:job/{job_id}"
    assert created["jobArn"] == expected_arn, (
        f"CreateJob answered an ARN of shape {created['jobArn'].split(':')[:5]!r}; expected the job ARN"
    )

    job = iot.describe_job(jobId=job_id)["job"]
    assert job["jobId"] == job_id, f"DescribeJob jobId {job['jobId']!r}, expected {job_id!r}"
    assert job["jobArn"] == expected_arn, "DescribeJob jobArn differs from the ARN CreateJob returned"
    assert job["description"] == description, f"description read back as {job['description']!r}"
    assert job["targetSelection"] == "SNAPSHOT", f"targetSelection read back as {job['targetSelection']!r}"
    assert job["targets"] == [thing_arn], f"targets read back as {len(job['targets'])} entries, not the one thing"
    assert job["jobExecutionsRolloutConfig"] == rollout, (
        f"rollout config read back as {job['jobExecutionsRolloutConfig']!r}, sent {rollout!r}"
    )
    assert job["abortConfig"] == abort, f"abort config read back as {job['abortConfig']!r}, sent {abort!r}"
    assert job["timeoutConfig"] == timeout, f"timeout config read back as {job['timeoutConfig']!r}"
    assert job["jobExecutionsRetryConfig"] == retry, (
        f"retry config read back as {job['jobExecutionsRetryConfig']!r}, sent {retry!r}"
    )
    assert job.get("presignedUrlConfig", {}) == {}, (
        f"a presigned URL config was never sent but reads back as {job['presignedUrlConfig']!r}"
    )
    assert job["status"] == "IN_PROGRESS", f"a new snapshot job reads status {job['status']!r}"

    stored = iot.get_job_document(jobId=job_id)["document"]
    assert json.loads(stored) == json.loads(document), f"GetJobDocument returned {stored!r}, sent {document!r}"

    executions = _poll(lambda: _executions_for(iot, job_id))
    assert [e["thingArn"] for e in executions] == [thing_arn], (
        f"the job has {len(executions)} execution(s); expected exactly one, for its one target thing"
    )
    status = executions[0]["jobExecutionSummary"]["status"]
    assert status == "QUEUED", f"the target's execution reads {status!r}; no device has fetched it"

    job_tags = iot.list_tags_for_resource(resourceArn=expected_arn)["tags"]
    assert {t["Key"]: t["Value"] for t in job_tags} == {"sim2real": CHECK}, (
        f"job tags read back as {job_tags!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

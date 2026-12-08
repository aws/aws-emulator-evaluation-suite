"""list-jobs-rejects-status-outside-enum."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'list-jobs-rejects-status-outside-enum'
GROUP = 'validation'
SERVICES = ['batch']

_JOB_STATUSES = {"SUBMITTED", "PENDING", "RUNNABLE", "STARTING", "RUNNING", "SUCCEEDED", "FAILED"}
# The refusal names every valid status, in an order not graded, and ends with the answer's own
# request id, which differs on every call.
_STATUS_LIST = re.compile(r"\[([A-Z, ]+)\]")
_REQUEST_ID = re.compile(r", RequestId: [0-9a-f-]+$")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected the listing to be refused, but it answered: {result!r}")


def _deadline(ctx, budget_s: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (min(budget_s, left - 5) if left else budget_s)


def _settle(ctx, read, what: str, budget_s: float = 300) -> dict | None:
    """The resource ``read`` returns once its status is VALID or INVALID; None when it is gone."""
    deadline = _deadline(ctx, budget_s)
    while True:
        item = read()
        if item is None or item["status"] in ("VALID", "INVALID"):
            return item
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still {item['status']!r} after {budget_s}s")
        time.sleep(2)


def _gone(ctx, read, what: str, budget_s: float = 420) -> None:
    deadline = _deadline(ctx, budget_s)
    while True:
        if read() is None:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still lists {budget_s}s after its delete")
        time.sleep(2)


def _first(items: list[dict]) -> dict | None:
    return items[0] if items else None


def _remove(ctx, read, disable, delete, what: str) -> None:
    """Disable, delete and wait until gone; a resource already absent is done."""
    item = _settle(ctx, read, what)
    if item is None:
        return
    if item["state"] != "DISABLED":
        disable()
        if _settle(ctx, read, what) is None:
            return
    delete()
    _gone(ctx, read, what)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Listing a queue's jobs by a status outside the job status enum is refused, naming the
    valid statuses, while the same listing by RUNNING, in either case, answers an empty list.

    Reference: https://docs.aws.amazon.com/batch/latest/APIReference/API_ListJobs.html
    """
    batch = ctx.client("batch")
    net = ctx.network()
    name = ctx.unique_name("sim2real-behav-batch-lj-")

    def read_ce():
        return _first(batch.describe_compute_environments(computeEnvironments=[name])["computeEnvironments"])

    def read_jq():
        return _first(batch.describe_job_queues(jobQueues=[name])["jobQueues"])

    ctx.on_cleanup(lambda: _remove(
        ctx, read_ce,
        lambda: batch.update_compute_environment(computeEnvironment=name, state="DISABLED"),
        lambda: batch.delete_compute_environment(computeEnvironment=name),
        "compute environment",
    ))
    ce = batch.create_compute_environment(
        computeEnvironmentName=name, type="MANAGED", state="ENABLED",
        computeResources={"type": "FARGATE", "maxvCpus": 1, "subnets": net.subnet_ids,
                          "securityGroupIds": [net.security_group_id]},
        tags={"sim2real": CHECK},
    )
    assert ce["computeEnvironmentArn"] == (
        f"arn:aws:batch:{ctx.region}:{ctx.account}:compute-environment/{name}"
    ), "the compute environment ARN is not this account's compute-environment/<name>"
    settled = _settle(ctx, read_ce, "compute environment")
    assert settled is not None and settled["status"] == "VALID", (
        f"the Fargate compute environment settled as {settled and settled['status']!r}"
    )

    ctx.on_cleanup(lambda: _remove(
        ctx, read_jq,
        lambda: batch.update_job_queue(jobQueue=name, state="DISABLED"),
        lambda: batch.delete_job_queue(jobQueue=name),
        "job queue",
    ))
    jq = batch.create_job_queue(
        jobQueueName=name, state="ENABLED", priority=1,
        computeEnvironmentOrder=[{"order": 1, "computeEnvironment": name}],
        tags={"sim2real": CHECK},
    )
    queue_arn = jq["jobQueueArn"]
    assert queue_arn == f"arn:aws:batch:{ctx.region}:{ctx.account}:job-queue/{name}", (
        "the job queue ARN is not this account's job-queue/<name>"
    )
    queue = _settle(ctx, read_jq, "job queue")
    assert queue is not None and queue["status"] == "VALID", (
        f"the job queue settled as {queue and queue['status']!r}"
    )

    listed = batch.list_jobs(jobQueue=queue_arn, jobStatus="RUNNING")
    assert listed["jobSummaryList"] == [], (
        f"a queue with no jobs listed {len(listed['jobSummaryList'])} RUNNING job(s)"
    )
    lowered = batch.list_jobs(jobQueue=queue_arn, jobStatus="running")
    assert lowered["jobSummaryList"] == [], (
        f"the lower-case status listed {len(lowered['jobSummaryList'])} job(s)"
    )

    code, message = _refusal(lambda: batch.list_jobs(jobQueue=queue_arn, jobStatus="COMPLETED"))
    listed_statuses = _STATUS_LIST.search(message)
    named = set(listed_statuses.group(1).split(", ")) if listed_statuses else set()
    message = _REQUEST_ID.sub(", RequestId: <id>", _STATUS_LIST.sub("[<statuses>]", message))
    expected = (
        "Error executing request, Exception : Invalid job status COMPLETED. Valid statuses are "
        "[<statuses>]., RequestId: <id>"
    )
    assert (code, message) == ("ClientException", expected), (
        f"status COMPLETED was refused with {(code, message)!r}, expected {('ClientException', expected)!r}"
    )
    assert named == _JOB_STATUSES, (
        f"the refusal names the valid statuses {sorted(named)!r}, expected {sorted(_JOB_STATUSES)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)

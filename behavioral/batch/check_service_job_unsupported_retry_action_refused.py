"""service-job-unsupported-retry-action-refused."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-job-unsupported-retry-action-refused"
GROUP = "validation"
SERVICES = ["batch"]


def _refusal(fn) -> tuple[str, str, str]:
    """Code, message and request id of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["RequestId"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _wait(ctx, read, done, what: str, budget_s: float = 240.0, every_s: float = 5.0):
    deadline = time.monotonic() + min(budget_s, max(ctx.time_left() - 30.0, 10.0))
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: condition not reached; last read {last!r}")
        time.sleep(every_s)


def _listed(batch, queue: str) -> set[str]:
    """Ids of every job in ``queue``, in any ServiceJobStatus, across all pages."""
    ids = set()
    for status in ("SUBMITTED", "PENDING", "RUNNABLE", "SCHEDULED", "STARTING", "RUNNING", "SUCCEEDED", "FAILED"):
        pages = batch.get_paginator("list_service_jobs").paginate(jobQueue=queue, jobStatus=status)
        ids.update(j["jobId"] for page in pages for j in page["jobSummaryList"])
    return ids


def _env(batch, name):
    found = batch.describe_service_environments(serviceEnvironments=[name])["serviceEnvironments"]
    return found[0] if found else None


def _queue(batch, name):
    found = batch.describe_job_queues(jobQueues=[name])["jobQueues"]
    return found[0] if found else None


def _remove_env(ctx, batch, name: str) -> None:
    env = _env(batch, name)
    if env is None:
        return
    if env["state"] != "DISABLED":
        batch.update_service_environment(serviceEnvironment=name, state="DISABLED")
    _wait(ctx, lambda: _env(batch, name), lambda e: e is None or e["status"] == "VALID", "environment settles")
    batch.delete_service_environment(serviceEnvironment=name)
    _wait(ctx, lambda: _env(batch, name), lambda e: e is None or e["status"] == "DELETED", "environment deleted")


def _remove_queue(ctx, batch, name: str) -> None:
    queue = _queue(batch, name)
    if queue is None:
        return
    if queue["state"] != "DISABLED":
        batch.update_job_queue(jobQueue=name, state="DISABLED")
    _wait(ctx, lambda: _queue(batch, name), lambda q: q is None or q["status"] == "VALID", "queue settles")
    batch.delete_job_queue(jobQueue=name)
    _wait(ctx, lambda: _queue(batch, name), lambda q: q is None or q["status"] == "DELETED", "queue deleted")


def _end_job(ctx, batch, job_id: str) -> None:
    if batch.describe_service_job(jobId=job_id)["status"] not in ("SUCCEEDED", "FAILED"):
        batch.terminate_service_job(jobId=job_id, reason="check cleanup")
    _wait(ctx, lambda: batch.describe_service_job(jobId=job_id)["status"],
          lambda s: s in ("SUCCEEDED", "FAILED"), "service job ends")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SubmitServiceJob refuses a retry strategy whose evaluateOnExit action is neither EXIT nor
    RETRY and queues nothing; the same submission with EXIT is accepted and the queued job reads
    back with the action stored in lower case."""
    batch = ctx.client("batch")
    env_name = ctx.unique_name("sim2real-behav-batch-se-")
    queue_name = ctx.unique_name("sim2real-behav-batch-jq-")
    job_name = ctx.unique_name("sim2real-behav-batch-job-")

    env_arn = batch.create_service_environment(
        serviceEnvironmentName=env_name,
        serviceEnvironmentType="SAGEMAKER_TRAINING",
        capacityLimits=[{"maxCapacity": 1, "capacityUnit": "NUM_INSTANCES"}],
    )["serviceEnvironmentArn"]
    ctx.on_cleanup(lambda: _remove_env(ctx, batch, env_name))
    assert env_arn == f"arn:aws:batch:{ctx.region}:{ctx.account}:service-environment/{env_name}", (
        "serviceEnvironmentArn does not name the environment just created"
    )
    _wait(ctx, lambda: _env(batch, env_name), lambda e: e["status"] == "VALID", "environment VALID")

    batch.create_job_queue(
        jobQueueName=queue_name,
        priority=1,
        jobQueueType="SAGEMAKER_TRAINING",
        serviceEnvironmentOrder=[{"order": 1, "serviceEnvironment": env_arn}],
    )
    ctx.on_cleanup(lambda: _remove_queue(ctx, batch, queue_name))
    _wait(ctx, lambda: _queue(batch, queue_name), lambda q: q["status"] == "VALID", "queue VALID")

    # A disabled environment holds submitted jobs in the queue, so nothing is dispatched.
    batch.update_service_environment(serviceEnvironment=env_name, state="DISABLED")
    _wait(ctx, lambda: _env(batch, env_name),
          lambda e: e["state"] == "DISABLED" and e["status"] == "VALID", "environment disabled")

    def submit(action: str):
        return batch.submit_service_job(
            jobName=job_name,
            jobQueue=queue_name,
            serviceJobType="SAGEMAKER_TRAINING",
            serviceRequestPayload=json.dumps({"TrainingJobName": job_name}),
            retryStrategy={"attempts": 2, "evaluateOnExit": [{"action": action, "onStatusReason": "AlgorithmError*"}]},
        )

    code, msg, rid = _refusal(lambda: submit("IGNORE"))
    assert code == "ClientException", f"expected ClientException, got {code!r}"
    expected = f"Error executing request, Exception : EvaluateOnExit action must be from [exit, retry]., RequestId: {rid}"
    assert msg == expected, f"message {msg!r}, expected {expected!r}"

    queued = _listed(batch, queue_name)
    assert queued == set(), f"a refused submission left {len(queued)} job(s) in the queue"

    job_id = submit("EXIT")["jobId"]
    ctx.on_cleanup(lambda j=job_id: _end_job(ctx, batch, j))
    assert len(job_id) == 36 and job_id.count("-") == 4, f"jobId has an unexpected shape (length {len(job_id)})"

    job = batch.describe_service_job(jobId=job_id)
    assert job["jobQueue"].endswith(f":job-queue/{queue_name}"), "the accepted job is not in the check's queue"
    stored = job["retryStrategy"]["evaluateOnExit"]
    assert stored == [{"action": "exit", "onStatusReason": "AlgorithmError*"}], f"stored evaluateOnExit {stored!r}"

    listed = _wait(ctx, lambda: _listed(batch, queue_name), lambda ids: job_id in ids, "accepted job listed")
    assert listed == {job_id}, f"the queue lists {len(listed)} job(s), expected only the accepted one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
